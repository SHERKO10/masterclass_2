import csv
import hashlib
import hmac
import io
import logging
import os
import re
import secrets
import sys
import time
import uuid
import warnings
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from urllib.parse import urlsplit

import click
import segno
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from flask import (Flask, Response, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect
from PIL import Image, ImageOps
from sqlalchemy import func, inspect, text
from sqlalchemy.exc import IntegrityError
from werkzeug.middleware.proxy_fix import ProxyFix

import mfa
from content import DEFAULTS, SETTINGS, seed
from models import (AdminUser, Block, Message, Objective, Partner, Pass, Registration,
                    Setting, Slide, Slot, Speaker, db)
from storage import content_type, make_storage, valid_key

BASE = Path(__file__).resolve().parent
INSTANCE = BASE / 'instance'
INSTANCE.mkdir(parents=True, exist_ok=True)

# Pillow : une image trop grande lève une erreur (au lieu d'un simple avertissement).
Image.MAX_IMAGE_PIXELS = 40_000_000
warnings.simplefilter('error', Image.DecompressionBombWarning)


# ---------- SECURITY HARDENING : environnement ----------
# Local (python app.py) = développement. Railway est détecté automatiquement ;
# APP_ENV=production / development permet de forcer le mode sur un autre hébergeur.
def detect_env():
    forced = os.environ.get('APP_ENV', '').strip().lower()
    if forced in ('production', 'prod'):
        return 'production'
    if forced in ('development', 'dev', 'local'):
        return 'development'
    on_railway = any(os.environ.get(k) for k in ('RAILWAY_ENVIRONMENT', 'RAILWAY_ENVIRONMENT_NAME', 'RAILWAY_PROJECT_ID'))
    return 'production' if on_railway else 'development'


IS_PROD = detect_env() == 'production'


def env_flag(name, default):
    v = os.environ.get(name)
    return default if v is None or v == '' else v.strip().lower() in ('1', 'true', 'yes', 'on')


# ---------- SECURITY HARDENING : journaux de sécurité (stdout -> logs Railway) ----------
# Jamais de mot de passe, de code MFA, de cookie ni de jeton dans les journaux.
# Les identifiants saisis sont réduits à une empreinte courte (un mot de passe tapé par erreur
# dans le champ « identifiant » ne doit pas fuiter).
seclog = logging.getLogger('security')
if not seclog.handlers:
    _h = logging.StreamHandler(sys.stdout)
    _h.setFormatter(logging.Formatter('%(asctime)s %(levelname)s security %(message)s'))
    seclog.addHandler(_h)
    seclog.propagate = False
seclog.setLevel(logging.INFO)


def fp(value):
    return hashlib.sha256((value or '').strip().lower().encode()).hexdigest()[:10]


def audit(event, level=logging.INFO, **kw):
    ip = request.remote_addr if request else '-'
    extra = ' '.join(f'{k}={v}' for k, v in kw.items())
    seclog.log(level, f'event={event} ip={ip} {extra}'.strip())


# ---------- SECURITY HARDENING : SECRET_KEY ----------
def load_secret():
    key = os.environ.get('SECRET_KEY')
    if key:
        if IS_PROD and len(key) < 32:
            raise RuntimeError('SECRET_KEY trop courte : 32 caractères minimum en production.')
        return key
    if IS_PROD:
        # Sans clé stable, chaque redéploiement invaliderait les sessions et les jetons CSRF,
        # et plusieurs workers n'auraient pas la même clé.
        raise RuntimeError('SECRET_KEY est obligatoire en production. '
                           'Générer : python -c "import secrets; print(secrets.token_hex(32))"')
    f = INSTANCE / 'secret.key'          # développement local : comportement historique
    if not f.exists():
        f.write_text(secrets.token_hex(32))
        os.chmod(f, 0o600)
    return f.read_text().strip()


# ---------- SECURITY HARDENING : base de données (SQLite local / PostgreSQL Railway) ----------
def database_uri():
    url = os.environ.get('DATABASE_URL', '').strip()
    if not url:
        if IS_PROD and os.environ.get('ALLOW_SQLITE_IN_PRODUCTION') != '1':
            raise RuntimeError('DATABASE_URL est obligatoire en production (ajoutez PostgreSQL sur Railway). '
                               'SQLite sur un disque éphémère perdrait toutes les données.')
        return 'sqlite:///app.db'
    # Railway / Heroku : postgres:// ou postgresql:// -> pilote psycopg 3 installé dans requirements.txt
    if url.startswith('postgres://'):
        url = 'postgresql://' + url[len('postgres://'):]
    if url.startswith('postgresql://'):
        url = 'postgresql+psycopg://' + url[len('postgresql://'):]
    return url


DB_URI = database_uri()
COOKIE_SECURE = env_flag('COOKIE_SECURE', IS_PROD)
BEHIND_PROXY = env_flag('BEHIND_PROXY', IS_PROD)

# ---------- SECURITY HARDENING : préfixe d'administration ----------
# ADMIN_PREFIX=portal  ->  /admin devient /portal. Non défini : /admin (comportement actuel).
# Ce n'est PAS un contrôle d'accès (l'authentification reste la vraie protection) : cela réduit
# seulement le bruit des scanners automatiques.
RESERVED_PATHS = {'media', 'static', 'ticket', 'verifier', 'contact', 'inscription', 'a-propos',
                  'programme', 'intervenants', 'partenaires', 'healthz'}
ADMIN_PREFIX = os.environ.get('ADMIN_PREFIX', 'admin').strip().strip('/') or 'admin'
if not re.fullmatch(r'[A-Za-z0-9_-]{1,40}', ADMIN_PREFIX) or ADMIN_PREFIX.lower() in RESERVED_PATHS:
    raise RuntimeError('ADMIN_PREFIX invalide : lettres, chiffres, - et _ uniquement (40 max), '
                       f'et différent de {", ".join(sorted(RESERVED_PATHS))}.')
ADMIN = '/' + ADMIN_PREFIX

IDLE_TIMEOUT = int(os.environ.get('ADMIN_IDLE_TIMEOUT', '7200'))      # inactivité (2 h, comme avant)
ABSOLUTE_TIMEOUT = int(os.environ.get('ADMIN_ABSOLUTE_TIMEOUT', '43200'))  # durée max d'une session (12 h)

app = Flask(__name__, instance_path=str(INSTANCE))
app.config.update(
    SECRET_KEY=load_secret(),
    SQLALCHEMY_DATABASE_URI=DB_URI,
    SQLALCHEMY_ENGINE_OPTIONS={'pool_pre_ping': True, 'pool_recycle': 280, 'hide_parameters': True},
    MAX_CONTENT_LENGTH=160 * 1024 * 1024,
    # __Host- : le navigateur refuse le cookie s'il n'est pas Secure, sans Domain et à la racine.
    SESSION_COOKIE_NAME='__Host-tcc_sid' if COOKIE_SECURE else 'tcc_sid',
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=COOKIE_SECURE,
    PREFERRED_URL_SCHEME='https' if COOKIE_SECURE else 'http',
    WTF_CSRF_TIME_LIMIT=None,
)

# Liste blanche optionnelle des noms d'hôte (protège contre les en-têtes Host forgés).
# Exemple : ALLOWED_HOSTS=monsite.com,www.monsite.com,.up.railway.app
_hosts = [h.strip() for h in os.environ.get('ALLOWED_HOSTS', '').split(',') if h.strip()]
if _hosts:
    app.config['TRUSTED_HOSTS'] = _hosts + ['healthcheck.railway.app']

# ---------- SECURITY HARDENING : reverse proxy Railway ----------
# Un seul proxy de confiance (Railway). x_host reste à 0 : on ne fait pas confiance à un
# X-Forwarded-Host qui pourrait être forgé (ProxyFix lit le Host tel que transmis par Railway).
if BEHIND_PROXY:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=int(os.environ.get('PROXY_HOPS', '1')), x_proto=1,
                            x_host=1 if env_flag('PROXY_TRUST_HOST', False) else 0)

db.init_app(app)


@app.before_request
def limit_public_body():
    # SECURITY HARDENING : seuls les formulaires d'administration (uploads) acceptent un gros corps.
    # Les formulaires publics (contact, inscription) sont plafonnés à 64 Ko : pas de DoS par gros POST.
    # Doit être enregistré AVANT CSRFProtect, qui lit le corps de la requête.
    if not (request.path == ADMIN or request.path.startswith(ADMIN + '/')):
        request.max_content_length = 64 * 1024


CSRFProtect(app)

# ---------- SECURITY HARDENING : Flask-Limiter (mémoire en local, Redis en production) ----------
REDIS_URL = os.environ.get('REDIS_URL', '').strip()
limiter = Limiter(
    get_remote_address, app=app, default_limits=['400 per hour'],
    storage_uri=REDIS_URL or 'memory://',
    storage_options={'socket_connect_timeout': 2, 'socket_timeout': 2} if REDIS_URL else {},
    in_memory_fallback_enabled=bool(REDIS_URL),   # Redis indisponible : le site reste en ligne
)
if IS_PROD and not REDIS_URL:
    seclog.warning('event=config_warning detail="REDIS_URL absente : limitation de débit en mémoire '
                   '(par worker). Ajoutez Redis sur Railway."')

# ---------- SECURITY HARDENING : stockage des médias ----------
storage = make_storage(INSTANCE / 'uploads', IS_PROD)

ph = PasswordHasher()
DUMMY_HASH = ph.hash(secrets.token_hex(8))

EMAIL_RE = re.compile(r'^[^@\s]{1,64}@[^@\s]{1,120}\.[^@\s]{2,}$')
PHONE_RE = re.compile(r'^\+?[0-9]{8,15}$')
REF_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'
STATUTS = ('en_attente', 'confirme', 'annule')
PARTNER_CATS = ('Organisateur', 'Institutionnel', 'Technique', 'Média', 'Sponsor')
app.jinja_env.globals['PLABEL'] = {'Organisateur': 'Organisateur', 'Institutionnel': 'Institution partenaire',
                                   'Technique': 'Partenaire technique', 'Média': 'Partenaire média', 'Sponsor': 'Sponsor'}


def blocks(section):
    return Block.query.filter_by(section=section).order_by(Block.ordre, Block.id).all()


def slides(zone):
    return Slide.query.filter_by(zone=zone).order_by(Slide.ordre, Slide.id).all()


@app.template_filter('tags')
def tags(t):
    return [x.strip() for x in (t or '').split(',') if x.strip()]


# ---------- helpers ----------

def parse_dt(v):
    return datetime.fromisoformat(v.strip().replace('Z', '+00:00'))


def settings():
    if 's' not in g:
        data = dict(DEFAULTS)
        data.update({s.key: s.value for s in Setting.query.all()})
        g.s = data
    return g.s


def capacity():
    try:
        return int(settings()['capacity'])
    except ValueError:
        return 60


def places_taken():
    q = db.session.query(func.coalesce(func.sum(Registration.places), 0))
    return int(q.filter(Registration.statut != 'annule').scalar())


def pass_options():
    early = datetime.now(timezone.utc) <= parse_dt(settings()['early_bird_deadline'])
    out = []
    for p in Pass.query.filter_by(actif=True).order_by(Pass.ordre, Pass.id):
        etu = p.price_early if early and p.price_early is not None else p.price_student
        out.append(dict(p=p, etu=etu, pro=p.price_pro))
    return out, early


def new_ref():
    while True:
        ref = 'TCC-2026-' + ''.join(secrets.choice(REF_ALPHABET) for _ in range(4))
        if not db.session.get(Registration, ref):
            return ref


def safe_back(default):
    # SECURITY HARDENING : redirection uniquement vers l'administration, jamais vers un autre site.
    back = request.form.get('back', '')
    if not back or '\\' in back or any(ord(c) < 32 for c in back) or back.startswith('//'):
        return default
    u = urlsplit(back)
    if u.scheme or u.netloc or not (u.path == ADMIN or u.path.startswith(ADMIN + '/')):
        return default
    return back


def esc_like(t):
    # SECURITY HARDENING : % et _ saisis par l'utilisateur sont littéraux dans les recherches LIKE.
    return t.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')


def remove_media(name):
    if name and valid_key(name):
        try:
            storage.delete(name)
        except Exception:
            seclog.exception('event=media_delete_failed')   # ne bloque pas l'action admin


# ---------- SECURITY HARDENING : validation des uploads ----------
# Aucun contrôle ne s'appuie sur le Content-Type envoyé par le navigateur (falsifiable).
IMAGE_EXT = {'.jpg', '.jpeg', '.png', '.webp'}
MAX_IMAGE = 5 * 1024 * 1024
MAX_VIDEO = 150 * 1024 * 1024


def _ext_ok(file, allowed):
    return Path(file.filename or '').suffix.lower() in allowed


def save_image(file):
    """Décode réellement l'image (Pillow), la ré-encode en WebP et jette tout le reste :
    métadonnées, scripts ou données ajoutées après l'image (polyglottes), profils... Seule la
    matrice de pixels est conservée."""
    if not _ext_ok(file, IMAGE_EXT):
        raise ValueError('Fichier image invalide. Formats acceptés : JPG, PNG, WebP.')
    data = file.stream.read(MAX_IMAGE + 1)
    if len(data) > MAX_IMAGE:
        raise ValueError('Image trop lourde (5 Mo maximum).')
    try:
        Image.open(io.BytesIO(data)).verify()
        im = Image.open(io.BytesIO(data))
        if im.format not in ('JPEG', 'PNG', 'WEBP'):
            raise ValueError
        if im.format == 'JPEG':
            im.draft('RGB', (2400, 2400))       # décodage réduit : moins de mémoire
        im = ImageOps.exif_transpose(im)
        im = im.convert('RGBA' if 'A' in im.getbands() else 'RGB')
        im.thumbnail((1200, 1200))
        out = io.BytesIO()
        im.save(out, 'WEBP', quality=88)
    except Exception:
        audit('upload_rejected', logging.WARNING, kind='image')
        raise ValueError('Fichier image invalide. Formats acceptés : JPG, PNG, WebP.')
    name = f'images/{uuid.uuid4().hex}.webp'
    storage.save(name, out.getvalue(), 'image/webp')
    return name


def _mp4_valid(f, size):
    """Parcourt les « boîtes » de plus haut niveau du conteneur MP4. Le fichier doit commencer
    par ftyp, contenir moov, et les boîtes doivent se suivre exactement jusqu'à la dernière
    octet : aucun script, HTML ou archive ne peut être collé avant ou après (anti-polyglotte)."""
    pos, count, has_moov = 0, 0, False
    while pos < size:
        f.seek(pos)
        hdr = f.read(8)
        if len(hdr) < 8:
            return False
        bsize, btype = int.from_bytes(hdr[:4], 'big'), hdr[4:8]
        hlen = 8
        if bsize == 1:
            ext = f.read(8)
            if len(ext) < 8:
                return False
            bsize, hlen = int.from_bytes(ext, 'big'), 16
        elif bsize == 0:
            bsize = size - pos
        if bsize < hlen or pos + bsize > size:
            return False
        if not all(32 <= c < 127 or c == 0xA9 for c in btype):
            return False
        if count == 0 and btype != b'ftyp':
            return False
        has_moov = has_moov or btype == b'moov'
        count += 1
        if count > 20000:
            return False
        pos += bsize
    return pos == size and has_moov and count >= 2


def save_video(file, prefix):
    if not _ext_ok(file, {'.mp4'}):
        raise ValueError('La vidéo doit être au format MP4.')
    f = file.stream
    f.seek(0, 2)
    size = f.tell()
    if size > MAX_VIDEO:
        raise ValueError('Vidéo trop lourde (150 Mo maximum).')
    if size < 16 or not _mp4_valid(f, size):
        audit('upload_rejected', logging.WARNING, kind='video')
        raise ValueError('La vidéo doit être au format MP4.')
    f.seek(0)
    name = f'videos/{prefix}-{uuid.uuid4().hex[:10]}.mp4'
    storage.save(name, f, 'video/mp4')
    return name


@app.context_processor
def inject():
    s = settings()
    return dict(S=s, year=datetime.now().year,
                media=lambda k: url_for('media', filename=s[k]) if s.get(k) else None)


@app.template_filter('mu')
def media_url(name):
    return url_for('media', filename=name) if name else ''


@app.template_filter('paras')
def paras(t):
    return [p.strip() for p in (t or '').split('\n\n') if p.strip()]


@app.template_filter('lines')
def lines(t):
    return [p.strip() for p in (t or '').splitlines() if p.strip()]


@app.template_filter('fcfa')
def fcfa(n):
    return f'{n:,}'.replace(',', '\u202f') + ' FCFA' if n is not None else ''


@app.template_filter('dt')
def fmt_dt(d):
    return d.strftime('%d/%m/%Y %H:%M') if d else ''


@app.after_request
def secure_headers(r):
    # SECURITY HARDENING : en-têtes de sécurité. La CSP d'origine est conservée à l'identique
    # (polices Google, images, vidéos locales) ; on y ajoute connect-src/upgrade-insecure-requests.
    csp = ("default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; "
           "font-src https://fonts.gstatic.com; img-src 'self' data:; media-src 'self'; "
           "connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
    if COOKIE_SECURE:
        csp += '; upgrade-insecure-requests'
    r.headers['Content-Security-Policy'] = csp
    r.headers['X-Content-Type-Options'] = 'nosniff'
    r.headers['X-Frame-Options'] = 'DENY'
    r.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    r.headers['Permissions-Policy'] = ('camera=(), microphone=(), geolocation=(), payment=(), usb=(), '
                                       'accelerometer=(), gyroscope=(), magnetometer=(), interest-cohort=()')
    r.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    r.headers['Cross-Origin-Resource-Policy'] = 'same-site'
    r.headers['X-Permitted-Cross-Domain-Policies'] = 'none'
    in_admin = request.path == ADMIN or request.path.startswith(ADMIN + '/')
    if in_admin or request.path.startswith(('/ticket', '/verifier')):
        r.headers['Cache-Control'] = 'no-store'
    if in_admin:
        r.headers['X-Robots-Tag'] = 'noindex, nofollow'
    if COOKIE_SECURE:
        hsts = 'max-age=31536000; includeSubDomains'
        if env_flag('HSTS_PRELOAD', False):
            hsts += '; preload'
        r.headers['Strict-Transport-Security'] = hsts
    return r


@app.errorhandler(CSRFError)
def csrf_error(e):
    audit('csrf_rejected', logging.WARNING, path=request.path)
    return render_template('error.html', code=400, msg='Votre session a expiré. Rechargez la page et recommencez.'), 400


@app.errorhandler(404)
def not_found(e):
    return render_template('error.html', code=404, msg='Cette page n’existe pas.'), 404


@app.errorhandler(413)
def too_big(e):
    return render_template('error.html', code=413, msg='Fichier trop volumineux.'), 413


@app.errorhandler(429)
def too_many(e):
    audit('rate_limited', logging.WARNING, path=request.path)
    return render_template('error.html', code=429, msg='Trop de requêtes. Patientez un moment avant de réessayer.'), 429


@app.errorhandler(500)
def server_error(e):
    # Page neutre : aucune trace, aucun détail technique envoyé au visiteur.
    seclog.error('event=server_error path=%s', request.path)
    return render_template('error.html', code=500, msg='Une erreur est survenue. Réessayez dans un instant.'), 500


# ---------- pages publiques ----------

@app.get('/media/<path:filename>')
def media(filename):
    # SECURITY HARDENING : seuls images/<id>.webp et videos/<nom>.mp4 sont servis (liste stricte),
    # que le stockage soit local ou S3. Pas de traversée de répertoire possible.
    if not valid_key(filename):
        abort(404)
    return storage.serve(filename)


@app.get('/healthz')
@limiter.exempt
def healthz():
    # Sonde de santé Railway (aucune donnée exposée).
    db.session.execute(text('SELECT 1'))
    return Response('ok', mimetype='text/plain', headers={'Cache-Control': 'no-store'})


@app.get('/')
def index():
    return render_template(
        'index.html', speakers=Speaker.query.order_by(Speaker.ordre, Speaker.id).all(),
        partners=Partner.query.order_by(Partner.ordre, Partner.id).all(), slides=slides('accueil'),
        modules=Slot.query.filter(Slot.type.in_(('red', 'blue', 'panel'))).order_by(Slot.ordre, Slot.id).all(),
        audience=blocks('audience'), apports=blocks('apport'), remaining=max(capacity() - places_taken(), 0))


@app.get('/a-propos')
def about():
    return render_template('about.html', slides=slides('apropos'),
                           objectives=Objective.query.order_by(Objective.ordre, Objective.id).all())


@app.get('/programme')
def programme():
    return render_template('programme.html', slides=slides('programme'), slots=Slot.query.order_by(Slot.ordre, Slot.id).all())


@app.get('/intervenants')
def speakers():
    return render_template('speakers.html', speakers=Speaker.query.order_by(Speaker.ordre, Speaker.id).all())


@app.get('/partenaires')
def partners():
    rows = Partner.query.order_by(Partner.ordre, Partner.id).all()
    groups = [(c, [p for p in rows if p.categorie == c]) for c in PARTNER_CATS]
    return render_template('partners.html', groups=[g_ for g_ in groups if g_[1]])


@app.route('/contact', methods=['GET', 'POST'])
@limiter.limit('5 per hour', methods=['POST'])
def contact():
    if request.method == 'POST':
        f = request.form
        if f.get('website'):
            return redirect(url_for('contact'))
        nom, email, msg = f.get('nom', '').strip(), f.get('email', '').strip(), f.get('message', '').strip()
        if not nom or not EMAIL_RE.match(email) or len(msg) < 5:
            flash('Renseignez votre nom, un email valide et votre message.', 'err')
        else:
            db.session.add(Message(nom=nom[:120], email=email[:160], sujet=f.get('sujet', '').strip()[:160], message=msg[:4000]))
            db.session.commit()
            flash('Message envoyé. Le secrétariat vous répondra rapidement.', 'ok')
            return redirect(url_for('contact'))
    return render_template('contact.html', f=request.form, faq=blocks('faq'))


@app.route('/inscription', methods=['GET', 'POST'])
@limiter.limit('10 per hour', methods=['POST'])
def register():
    s = settings()
    opts, early = pass_options()
    left = max(capacity() - places_taken(), 0)
    closed = (s['registration_open'] != '1' or left <= 0
              or datetime.now(timezone.utc) > parse_dt(s['registration_deadline']))
    if request.method == 'POST':
        f = request.form
        if f.get('website'):
            return redirect(url_for('register'))
        errors = []
        nom, prenom = f.get('nom', '').strip()[:80], f.get('prenom', '').strip()[:80]
        email = f.get('email', '').strip().lower()
        tel = re.sub(r'[\s.\-()]', '', f.get('telephone', ''))
        cat = f.get('categorie')
        choice = next((o for o in opts if o['p'].code == f.get('pass')), None)
        if closed:
            errors.append('Les inscriptions sont closes.')
        if not nom or not prenom:
            errors.append('Nom et prénom sont obligatoires.')
        if not EMAIL_RE.match(email):
            errors.append('Adresse email invalide.')
        if not PHONE_RE.match(tel):
            errors.append('Numéro WhatsApp invalide (ex. +228 90 00 00 00).')
        if cat not in ('etudiant', 'pro'):
            errors.append('Choisissez un tarif.')
        if not choice:
            errors.append('Choisissez un pass.')
        elif cat in ('etudiant', 'pro'):
            amount = choice['etu'] if cat == 'etudiant' else choice['pro']
            if amount is None:
                errors.append('Ce pass n’est pas disponible pour ce tarif.')
            elif choice['p'].places > left:
                errors.append('Il ne reste pas assez de places pour ce pass.')
            elif Registration.query.filter(Registration.email == email, Registration.pass_code == choice['p'].code,
                                           Registration.statut != 'annule').first():
                errors.append('Une réservation existe déjà pour cet email avec ce pass.')
        if not errors:
            reg = Registration(id=new_ref(), nom=nom, prenom=prenom, email=email, telephone=tel,
                               pass_code=choice['p'].code, categorie=cat,
                               organisation=f.get('organisation', '').strip()[:120],
                               montant=amount, places=choice['p'].places, token=secrets.token_hex(16))
            db.session.add(reg)
            db.session.commit()
            return redirect(url_for('ticket', ref=reg.id, k=reg.token))
        for e in errors:
            flash(e, 'err')
    return render_template('register.html', opts=opts, early=early, closed=closed, remaining=left, f=request.form)


@app.get('/ticket/<ref>')
def ticket(ref):
    r = db.session.get(Registration, ref)
    # SECURITY HARDENING : comparaison à temps constant sur des octets (un « k » non-ASCII
    # faisait planter secrets.compare_digest(str, str) en erreur 500).
    if not r or not hmac.compare_digest(request.args.get('k', '').encode(), r.token.encode()):
        abort(404)
    p = Pass.query.filter_by(code=r.pass_code).first()
    qr = segno.make(url_for('verify', ref=r.id, _external=True), error='m').png_data_uri(
        scale=6, border=2, dark='#020a24', light='#ffffff')
    return render_template('ticket.html', r=r, p=p, qr=qr)


@app.get('/verifier/<ref>')
@limiter.limit('30 per minute;300 per hour')
def verify(ref):
    r = db.session.get(Registration, ref)
    p = Pass.query.filter_by(code=r.pass_code).first() if r else None
    return render_template('verify.html', r=r, p=p)


# ---------- administration ----------

def session_fp(user):
    # Empreinte liée au hash du mot de passe : changer le mot de passe (create-admin) ou supprimer
    # le compte invalide immédiatement toutes les sessions existantes.
    return hmac.new(app.config['SECRET_KEY'].encode(), user.password_hash.encode(), 'sha256').hexdigest()[:24]


def start_session(user):
    session.clear()                       # nouvelle session : pas de fixation possible
    now = time.time()
    session.update(uid=user.id, ts=now, iat=now, sv=session_fp(user))


def current_admin():
    uid = session.get('uid')
    if not uid:
        return None
    now = time.time()
    if now - session.get('ts', 0) > IDLE_TIMEOUT or now - session.get('iat', 0) > ABSOLUTE_TIMEOUT:
        return None
    user = db.session.get(AdminUser, uid)
    if not user or not hmac.compare_digest(session.get('sv', ''), session_fp(user)):
        return None
    return user


def admin_required(fn):
    @wraps(fn)
    def wrapper(*a, **k):
        user = current_admin()
        if not user:
            if session.get('uid'):
                audit('session_expired_or_revoked')
            session.clear()
            return redirect(url_for('admin_login'))
        g.admin = user
        session['ts'] = time.time()
        return fn(*a, **k)
    return wrapper


def _login_key():
    # Limite par COMPTE ciblé (en plus de la limite par IP) : bloque le brute force distribué.
    return 'login:' + fp(request.form.get('username', ''))


def _mfa_key():
    return 'mfa:' + str(session.get('mfa_uid', '-'))


@app.route(f'{ADMIN}/login', methods=['GET', 'POST'])
@limiter.limit('8 per minute;40 per hour', methods=['POST'])
@limiter.limit('10 per 15 minutes', key_func=_login_key, scope='login-account', methods=['POST'])
def admin_login():
    if request.method == 'POST':
        uname = request.form.get('username', '').strip()
        user = AdminUser.query.filter_by(username=uname).first()
        ok = False
        try:
            ph.verify(user.password_hash if user else DUMMY_HASH, request.form.get('password', ''))
            ok = user is not None
        except (VerificationError, InvalidHashError):
            pass
        if ok:
            if ph.check_needs_rehash(user.password_hash):
                user.password_hash = ph.hash(request.form['password'])
                db.session.commit()
            if user.totp_secret:
                # Mot de passe correct mais MFA activé : session intermédiaire de 5 minutes.
                session.clear()
                session.update(mfa_uid=user.id, mfa_ts=time.time())
                audit('login_password_ok_mfa_required', user=fp(uname))
                return redirect(url_for('admin_mfa'))
            start_session(user)
            audit('login_success', user=fp(uname), mfa='off')
            return redirect(url_for('admin_home'))
        audit('login_failed', logging.WARNING, user=fp(uname))
        time.sleep(0.4)
        flash('Identifiants incorrects.', 'err')
    return render_template('admin/login.html')


@app.route(f'{ADMIN}/mfa', methods=['GET', 'POST'])
@limiter.limit('10 per 5 minutes', methods=['POST'])
@limiter.limit('6 per 5 minutes', key_func=_mfa_key, scope='mfa-account', methods=['POST'])
def admin_mfa():
    user = db.session.get(AdminUser, session.get('mfa_uid') or 0)
    if not user or not user.totp_secret or time.time() - session.get('mfa_ts', 0) > 300:
        session.clear()
        return redirect(url_for('admin_login'))
    if request.method == 'POST':
        secret = mfa.decrypt(user.totp_secret, app.config['SECRET_KEY'])
        step = mfa.check(secret, request.form.get('code', ''), user.totp_last_step)
        if step is not None:
            user.totp_last_step = step          # anti-rejeu
            db.session.commit()
            start_session(user)
            audit('login_success', user=fp(user.username), mfa='ok')
            return redirect(url_for('admin_home'))
        audit('mfa_failed', logging.WARNING, user=fp(user.username))
        time.sleep(0.4)
        flash('Code incorrect ou expiré.', 'err')
    return render_template('admin/mfa.html')


@app.post(f'{ADMIN}/logout')
def admin_logout():
    if session.get('uid'):
        audit('logout')
    session.clear()
    return redirect(url_for('admin_login'))


@app.route(f'{ADMIN}/securite', methods=['GET', 'POST'])
@admin_required
@limiter.limit('20 per hour', methods=['POST'])
def admin_security():
    """Activation / désactivation du MFA (optionnel). Page accessible par URL : /<prefix>/securite"""
    user, key = g.admin, app.config['SECRET_KEY']
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'enable' and not user.totp_secret:
            pending = mfa.decrypt(session.get('mfa_pending', ''), key)
            step = mfa.check(pending, request.form.get('code', ''))
            if step is None:
                flash('Code incorrect. Vérifiez l’heure de votre téléphone et réessayez.', 'err')
            else:
                user.totp_secret, user.totp_last_step = mfa.encrypt(pending, key), step
                db.session.commit()
                session.pop('mfa_pending', None)
                audit('mfa_enabled', user=fp(user.username))
                flash('Authentification à deux facteurs activée.', 'ok')
        elif action == 'disable' and user.totp_secret:
            pw_ok = True
            try:
                ph.verify(user.password_hash, request.form.get('password', ''))
            except (VerificationError, InvalidHashError):
                pw_ok = False
            step = mfa.check(mfa.decrypt(user.totp_secret, key), request.form.get('code', ''), user.totp_last_step)
            if pw_ok and step is not None:
                user.totp_secret = user.totp_last_step = None
                db.session.commit()
                audit('mfa_disabled', logging.WARNING, user=fp(user.username))
                flash('Authentification à deux facteurs désactivée.', 'ok')
            else:
                audit('mfa_disable_refused', logging.WARNING, user=fp(user.username))
                flash('Mot de passe ou code incorrect.', 'err')
        return redirect(url_for('admin_security'))
    qr = secret = None
    if not user.totp_secret:
        pending = mfa.decrypt(session.get('mfa_pending', ''), key)
        if not pending:
            pending = mfa.new_secret()
            session['mfa_pending'] = mfa.encrypt(pending, key)
        secret = pending
        qr = segno.make(mfa.uri(pending, user.username, 'Masterclass IPNET'), error='m').png_data_uri(
            scale=6, border=2, dark='#020a24', light='#ffffff')
    return render_template('admin/security.html', enabled=bool(user.totp_secret), qr=qr, secret=secret)


@app.get(f'{ADMIN}')
@admin_required
def admin_home():
    taken, cap = places_taken(), capacity()
    paid = db.session.query(func.coalesce(func.sum(Registration.montant), 0)).filter_by(statut='confirme').scalar()
    wait = db.session.query(func.coalesce(func.sum(Registration.montant), 0)).filter_by(statut='en_attente').scalar()
    by_pass = db.session.query(Registration.pass_code, func.count(Registration.id), func.sum(Registration.montant)) \
        .filter(Registration.statut != 'annule').group_by(Registration.pass_code).all()
    names = {p.code: p.nom for p in Pass.query.all()}
    return render_template('admin/dashboard.html', taken=taken, cap=cap, paid=paid, wait=wait,
                           pct=min(round(taken * 100 / cap), 100) if cap else 0,
                           by_pass=[(names.get(c, c), n, m or 0) for c, n, m in by_pass],
                           confirmed=Registration.query.filter_by(statut='confirme').count(),
                           latest=Registration.query.order_by(Registration.created_at.desc()).limit(8).all())


def reg_query():
    q = Registration.query
    t = request.args.get('q', '').strip()
    if t:
        like = f'%{esc_like(t)}%'
        q = q.filter(db.or_(*(c.ilike(like, escape='\\') for c in (
            Registration.nom, Registration.prenom, Registration.email, Registration.id, Registration.telephone))))
    if request.args.get('pass'):
        q = q.filter(Registration.pass_code == request.args['pass'])
    if request.args.get('statut') in STATUTS:
        q = q.filter(Registration.statut == request.args['statut'])
    return q.order_by(Registration.created_at.desc())


@app.get(f'{ADMIN}/inscriptions')
@admin_required
def admin_regs():
    return render_template('admin/registrations.html', rows=reg_query().limit(500).all(),
                           passes=Pass.query.order_by(Pass.ordre).all(), statuts=STATUTS)


@app.post(f'{ADMIN}/inscriptions/<ref>/statut')
@admin_required
def admin_reg_status(ref):
    r = db.session.get(Registration, ref) or abort(404)
    if request.form.get('statut') not in STATUTS:
        abort(400)
    r.statut = request.form['statut']
    db.session.commit()
    audit('registration_status', admin=g.admin.id, ref=r.id, statut=r.statut)
    flash(f'{r.id} : statut mis à jour.', 'ok')
    return redirect(safe_back(url_for('admin_regs')))


@app.post(f'{ADMIN}/inscriptions/<ref>/supprimer')
@admin_required
def admin_reg_delete(ref):
    db.session.delete(db.session.get(Registration, ref) or abort(404))
    db.session.commit()
    audit('registration_deleted', logging.WARNING, admin=g.admin.id, ref=ref)
    flash('Inscription supprimée.', 'ok')
    return redirect(safe_back(url_for('admin_regs')))


def csv_safe(v):
    v = '' if v is None else str(v)
    return "'" + v if v[:1] in ('=', '+', '-', '@', '\t', '\r') else v


@app.get(f'{ADMIN}/inscriptions.csv')
@admin_required
def admin_export():
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=';')
    w.writerow(['Référence', 'Nom', 'Prénom', 'Email', 'WhatsApp', 'Pass', 'Tarif', 'Organisation', 'Montant FCFA', 'Statut', 'Date'])
    for r in reg_query().all():
        w.writerow([csv_safe(x) for x in (r.id, r.nom, r.prenom, r.email, r.telephone, r.pass_code, r.categorie,
                                          r.organisation, r.montant, r.statut, fmt_dt(r.created_at))])
    audit('csv_export', admin=g.admin.id)
    name = f'inscriptions-{datetime.now():%Y%m%d-%H%M}.csv'
    return Response('\ufeff' + buf.getvalue(), mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition': f'attachment; filename={name}'})


def F(name, label, kind='text', req=False, opts=None, null=False, hint=''):
    return dict(name=name, label=label, kind=kind, req=req, opts=opts, null=null, hint=hint)


ENTITIES = {
    'intervenants': dict(model=Speaker, title='Intervenants', cols=['nom', 'role', 'organisation', 'ordre'], order=(Speaker.ordre, Speaker.id),
                         fields=[F('nom', 'Nom complet', req=True), F('role', 'Rôle', req=True), F('organisation', 'Entreprise / organisation'),
                                 F('bio', 'Biographie', 'textarea'), F('photo', 'Photo (JPG, PNG, WebP, 5 Mo max)', 'image'), F('ordre', 'Ordre d’affichage', 'number')]),
    'partenaires': dict(model=Partner, title='Partenaires', cols=['nom', 'categorie', 'lien_web', 'ordre'], order=(Partner.ordre, Partner.id),
                        fields=[F('nom', 'Nom', req=True), F('categorie', 'Catégorie', 'select', True, PARTNER_CATS),
                                F('logo', 'Logo (PNG, WebP, JPG)', 'image'), F('lien_web', 'Site web', 'url'),
                                F('description', 'Description (affichée dans la fenêtre de détail)', 'textarea'),
                                F('tags', 'Mots-clés (séparés par des virgules)'), F('ordre', 'Ordre d’affichage', 'number')]),
    'public': dict(model=Block, title='Publics visés (À qui s’adresse la masterclass)', cols=['titre', 'ordre'], order=(Block.ordre, Block.id), where={'section': 'audience'},
                   fields=[F('titre', 'Profil', req=True), F('texte', 'Description', 'textarea'), F('ordre', 'Ordre', 'number')]),
    'apports': dict(model=Block, title='Chiffres de l’accueil (Ce que vous repartez avec)', cols=['valeur', 'titre', 'ordre'], order=(Block.ordre, Block.id), where={'section': 'apport'},
                    fields=[F('valeur', 'Chiffre (ex. 7)', req=True), F('titre', 'Libellé', req=True), F('ordre', 'Ordre', 'number')]),
    'faq': dict(model=Block, title='Questions fréquentes', cols=['titre', 'ordre'], order=(Block.ordre, Block.id), where={'section': 'faq'},
                fields=[F('titre', 'Question', req=True), F('texte', 'Réponse', 'textarea'), F('ordre', 'Ordre', 'number')]),
    'galerie': dict(model=Slide, title='Galerie (diaporamas)', cols=['zone', 'titre', 'legende', 'ordre'], order=(Slide.zone, Slide.ordre, Slide.id),
                    fields=[F('zone', 'Emplacement', 'select', True, ('accueil', 'apropos', 'programme')), F('image', 'Image (JPG, PNG, WebP, 5 Mo max)', 'image', True),
                            F('titre', 'Titre'), F('legende', 'Légende'), F('ordre', 'Ordre', 'number')]),
    'programme': dict(model=Slot, title='Programme', cols=['debut', 'fin', 'titre', 'type'], order=(Slot.ordre, Slot.id),
                      fields=[F('debut', 'Début (ex. 08h00)', req=True), F('fin', 'Fin'), F('titre', 'Titre', req=True),
                              F('description', 'Description', 'textarea'),
                              F('type', 'Type (couleur)', 'select', True, ('autre', 'accueil', 'ouverture', 'red', 'blue', 'panel', 'pause')),
                              F('ordre', 'Ordre', 'number')]),
    'objectifs': dict(model=Objective, title='Objectifs', cols=['titre', 'ordre'], order=(Objective.ordre, Objective.id),
                      fields=[F('titre', 'Titre', req=True), F('texte', 'Texte', 'textarea'), F('ordre', 'Ordre', 'number')]),
    'pass': dict(model=Pass, title='Pass et tarifs', cols=['code', 'nom', 'price_early', 'price_student', 'price_pro', 'places', 'actif'], order=(Pass.ordre, Pass.id),
                 fields=[F('code', 'Code (minuscules, sans espace)', req=True), F('nom', 'Nom', req=True), F('description', 'Accroche'),
                         F('features', 'Contenu (une ligne par élément)', 'textarea'),
                         F('price_early', 'Prix étudiant Early Bird (FCFA)', 'number', null=True),
                         F('price_student', 'Prix étudiant standard (FCFA)', 'number', null=True),
                         F('price_pro', 'Prix professionnel (FCFA)', 'number', null=True),
                         F('places', 'Places consommées par réservation', 'number', req=True), F('ordre', 'Ordre', 'number'),
                         F('actif', 'Visible et réservable', 'bool')]),
}


def entity(ent):
    return ENTITIES.get(ent) or abort(404)


@app.get(f'{ADMIN}/<ent>')
@admin_required
def admin_list(ent):
    cfg = entity(ent)
    edit = request.args.get('edit', type=int)
    obj = db.session.get(cfg['model'], edit) if edit else None
    return render_template('admin/crud.html', ent=ent, cfg=cfg, obj=obj, rows=cfg['model'].query.filter_by(**cfg.get('where', {})).order_by(*cfg['order']).all())


@app.post(f'{ADMIN}/<ent>/save')
@admin_required
def admin_save(ent):
    cfg = entity(ent)
    M, f = cfg['model'], request.form
    obj = (db.session.get(M, f.get('id', type=int)) or abort(404)) if f.get('id') else M()
    for wk, wv in cfg.get('where', {}).items():
        setattr(obj, wk, wv)
    try:
        for fld in cfg['fields']:
            n, k, raw = fld['name'], fld['kind'], f.get(fld['name'], '').strip()
            if k == 'image':
                file = request.files.get(n)
                if file and file.filename:
                    old = getattr(obj, n)
                    setattr(obj, n, save_image(file))
                    remove_media(old)
                if fld['req'] and not getattr(obj, n):
                    raise ValueError(f'« {fld["label"]} » est obligatoire.')
                continue
            if k == 'bool':
                val = n in f
            elif k == 'number':
                val = int(raw) if re.fullmatch(r'-?\d{1,9}', raw) else None
                if val is None and not fld['null']:
                    val = 0
            elif k == 'select':
                if raw not in fld['opts']:
                    abort(400)
                val = raw
            elif k == 'url':
                if raw and not re.match(r'^https?://', raw):
                    raise ValueError(f'{fld["label"]} : le lien doit commencer par http:// ou https://')
                val = raw[:300]
            else:
                val = raw[:4000 if k == 'textarea' else 200]
                if n == 'code':
                    val = re.sub(r'[^a-z0-9_-]', '', val.lower())
            if fld['req'] and val in ('', None):
                raise ValueError(f'« {fld["label"]} » est obligatoire.')
            setattr(obj, n, val)
        db.session.add(obj)
        db.session.commit()
        audit('content_saved', admin=g.admin.id, entity=ent, id=obj.id)
        flash('Enregistré.', 'ok')
    except ValueError as e:
        db.session.rollback()
        flash(str(e), 'err')
        return redirect(url_for('admin_list', ent=ent, edit=f.get('id')))
    except IntegrityError:
        db.session.rollback()
        flash('Ce code existe déjà.', 'err')
    return redirect(url_for('admin_list', ent=ent))


@app.post(f'{ADMIN}/<ent>/<int:oid>/supprimer')
@admin_required
def admin_delete(ent, oid):
    cfg = entity(ent)
    obj = db.session.get(cfg['model'], oid) or abort(404)
    for fld in cfg['fields']:
        if fld['kind'] == 'image':
            remove_media(getattr(obj, fld['name']))
    db.session.delete(obj)
    db.session.commit()
    audit('content_deleted', logging.WARNING, admin=g.admin.id, entity=ent, id=oid)
    flash('Supprimé.', 'ok')
    return redirect(url_for('admin_list', ent=ent))


@app.route(f'{ADMIN}/reglages', methods=['GET', 'POST'])
@admin_required
def admin_settings():
    fields = [s for s in SETTINGS if s[3] != 'media']
    if request.method == 'POST':
        try:
            values = {}
            for key, _, label, kind, _g in fields:
                v = request.form.get(key, '').strip()[:4000]
                if kind == 'datetime':
                    parse_dt(v)
                elif kind == 'url' and not re.match(r'^https?://', v):
                    raise ValueError(f'{label} : lien invalide.')
                elif kind == 'number' and not v.isdigit():
                    raise ValueError(f'{label} : nombre attendu.')
                elif kind.startswith('select:') and v not in kind[7:].split(','):
                    raise ValueError(f'{label} : choix invalide.')
                values[key] = v
        except ValueError as e:
            flash(f'Valeur invalide : {e}', 'err')
        else:
            for key, v in values.items():
                row = db.session.get(Setting, key) or Setting(key=key)
                row.value = v
                db.session.add(row)
            db.session.commit()
            audit('settings_saved', admin=g.admin.id)
            flash('Réglages enregistrés.', 'ok')
            return redirect(url_for('admin_settings'))
    groups = {}
    for s in fields:
        groups.setdefault(s[4], []).append(s)
    return render_template('admin/settings.html', groups=groups)


MEDIA = {'media_logo': ('Logo', 'image'), 'media_hero': ('Vidéo d’accueil (hero.mp4)', 'video'),
         'media_ticker': ('Vidéo de la page inscription (ticker.mp4)', 'video')}


@app.route(f'{ADMIN}/medias', methods=['GET', 'POST'])
@admin_required
def admin_media():
    if request.method == 'POST':
        key = request.form.get('key')
        if key not in MEDIA:
            abort(400)
        row = db.session.get(Setting, key) or Setting(key=key, value='')
        try:
            if request.form.get('action') == 'delete':
                remove_media(row.value)
                row.value = ''
            else:
                file = request.files.get('file')
                if not file or not file.filename:
                    raise ValueError('Choisissez un fichier.')
                new = save_image(file) if MEDIA[key][1] == 'image' else save_video(file, key[6:])
                remove_media(row.value)
                row.value = new
            db.session.add(row)
            db.session.commit()
            audit('media_updated', admin=g.admin.id, key=key)
            flash('Média mis à jour.', 'ok')
        except ValueError as e:
            flash(str(e), 'err')
        return redirect(url_for('admin_media'))
    return render_template('admin/media.html', items=[(k, v[0], v[1], settings()[k]) for k, v in MEDIA.items()])


@app.get(f'{ADMIN}/messages')
@admin_required
def admin_messages():
    rows = Message.query.order_by(Message.created_at.desc()).limit(200).all()
    return render_template('admin/messages.html', rows=rows)


@app.post(f'{ADMIN}/messages/<int:mid>/<action>')
@admin_required
def admin_message_action(mid, action):
    m = db.session.get(Message, mid) or abort(404)
    if action == 'supprimer':
        db.session.delete(m)
    elif action == 'lu':
        m.lu = True
    else:
        abort(404)
    db.session.commit()
    audit('message_' + action, admin=g.admin.id, id=mid)
    return redirect(url_for('admin_messages'))


@app.context_processor
def admin_counters():
    if (request.path == ADMIN or request.path.startswith(ADMIN + '/')) and session.get('uid'):
        return dict(unread=Message.query.filter_by(lu=False).count())
    return {}


# ---------- CLI ----------

@app.cli.command('create-admin')
@click.argument('username')
def create_admin(username):
    pw = click.prompt('Mot de passe (12 caractères minimum)', hide_input=True, confirmation_prompt=True)
    if len(pw) < 12:
        raise click.ClickException('Mot de passe trop court.')
    user = AdminUser.query.filter_by(username=username).first() or AdminUser(username=username)
    user.password_hash = ph.hash(pw)
    db.session.add(user)
    db.session.commit()
    click.echo(f'Administrateur « {username} » enregistré.')


def ensure_columns():
    # Migration légère (SQLite et PostgreSQL). Les noms viennent de cette table constante,
    # jamais d'une entrée utilisateur : le text() est sûr.
    wanted = {
        'partenaires': (('description', 'TEXT'), ('tags', 'VARCHAR(200)')),
        'users_admin': (('totp_secret', 'VARCHAR(255)'), ('totp_last_step', 'BIGINT')),
    }
    insp = inspect(db.engine)
    for table, cols in wanted.items():
        have = {c['name'] for c in insp.get_columns(table)}
        for name, ddl in cols:
            if name not in have:
                db.session.execute(text(f'ALTER TABLE {table} ADD COLUMN {name} {ddl}'))
    db.session.commit()


@app.cli.command('migrate-media')
@click.option('--source', default=str(INSTANCE / 'uploads'), show_default=True, help='Dossier local à copier.')
def migrate_media(source):
    """Copie les médias existants (images/, videos/) vers le stockage configuré (ex. S3).
    Les noms ne changent pas : aucune modification de la base de données n'est nécessaire."""
    root, n = Path(source), 0
    for f in sorted(root.glob('*/*')):
        key = f'{f.parent.name}/{f.name}'
        if f.is_file() and valid_key(key):
            with open(f, 'rb') as fh:
                storage.save(key, fh, content_type(key))
            n += 1
    click.echo(f'{n} fichier(s) copié(s) vers le stockage « {storage.name} ».')


@app.cli.command('disable-mfa')
@click.argument('username')
def disable_mfa(username):
    """Secours : désactive le MFA d'un administrateur (téléphone perdu). Nécessite l'accès au serveur."""
    user = AdminUser.query.filter_by(username=username).first()
    if not user:
        raise click.ClickException('Administrateur introuvable.')
    user.totp_secret = user.totp_last_step = None
    db.session.commit()
    click.echo(f'MFA désactivé pour « {username} ».')


with app.app_context():
    db.create_all()
    ensure_columns()
    seed()

if __name__ == '__main__':
    app.run(debug=False, host='127.0.0.1', port=5000)
