import csv
import hashlib
import hmac
import io
import logging
import os
import re
import secrets
import shutil
import sys
import tempfile
import time
import unicodedata
import uuid
import warnings
import zipfile
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from urllib.parse import urlsplit

import click
import segno
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from flask import (Flask, Response, abort, flash, g, jsonify, redirect, render_template, send_file,
                   request, session, url_for)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect
from PIL import Image, ImageOps
from sqlalchemy import func, inspect, text
from sqlalchemy.exc import IntegrityError
from werkzeug.middleware.proxy_fix import ProxyFix

import backup
import mfa
import pricing
import tickets
from content import (DEFAULTS, GROUP_TARIFFS, LEGACY_FEATURES, PASS_DEFAULTS_BY_CODE,
                     SETTINGS, seed)
from models import (AdminUser, Block, GroupTariff, Message, Objective, Partner, Pass, Registration,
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
    elif request.path == ADMIN + '/sauvegarde/import':
        # L'archive contient aussi les vidéos : plafond dédié (BACKUP_MAX_MB, 600 Mo par défaut).
        request.max_content_length = int(os.environ.get('BACKUP_MAX_MB', '600')) * 1024 * 1024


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


def max_quantity():
    try:
        return max(1, min(int(settings()['max_quantity']), 500))
    except (ValueError, KeyError):
        return 50


def pass_stats():
    """Capacité par pass : unités vendues (quantités) confirmées / en attente, et restantes.
    Les réservations en attente retiennent leurs places (comme pour la capacité globale)."""
    rows = db.session.query(Registration.pass_code, Registration.statut, func.coalesce(func.sum(Registration.quantite), 0)) \
        .filter(Registration.statut != 'annule').group_by(Registration.pass_code, Registration.statut).all()
    sold = {}
    for code, statut, n in rows:
        sold.setdefault(code, {})[statut] = int(n)
    out = {}
    for p in Pass.query.order_by(Pass.ordre, Pass.id):
        c, w = sold.get(p.code, {}).get('confirme', 0), sold.get(p.code, {}).get('en_attente', 0)
        out[p.code] = dict(p=p, cap=p.capacite, confirmed=c, pending=w,
                           left=None if p.capacite is None else max(p.capacite - c - w, 0))
    return out


def group_tariffs():
    return GroupTariff.query.filter_by(actif=True).order_by(GroupTariff.pass_code, GroupTariff.min_qty).all()


def pass_options():
    early = datetime.now(timezone.utc) <= parse_dt(settings()['early_bird_deadline'])
    groups, stats, left_seats = group_tariffs(), pass_stats(), max(capacity() - places_taken(), 0)
    out = []
    for p in Pass.query.filter_by(actif=True).order_by(Pass.ordre, Pass.id):
        etu, etu_t = pricing.base_price(p, 'etudiant', early)
        pro, pro_t = pricing.base_price(p, 'pro', early)
        gs = [dict(min=g.min_qty, cat=g.categorie, prix=g.prix) for g in groups if g.pass_code == p.code]
        left = left_seats // max(p.places, 1)
        if stats[p.code]['left'] is not None:
            left = min(left, stats[p.code]['left'])
        out.append(dict(p=p, etu=etu, pro=pro, etu_tarif=etu_t, pro_tarif=pro_t, etu_std=p.price_student, pro_std=p.price_pro,
                        groups=gs, left=left, best_group=min((g['prix'] for g in gs), default=None),
                        group_min=min((g['min'] for g in gs), default=None)))
    return out, early


def lock_registrations():
    """Sérialise les inscriptions concurrentes (PostgreSQL : verrou consultatif de transaction),
    pour que les limites de places ne puissent pas être dépassées par deux requêtes simultanées.
    Le verrou est libéré au commit/rollback. SQLite sérialise déjà les écritures."""
    if db.engine.dialect.name == 'postgresql':
        db.session.execute(text('SELECT pg_advisory_xact_lock(:k)'), {'k': 7421001})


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


def save_image(file, max_side=1200):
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
        im.thumbnail((max_side, max_side))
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


@app.template_global()
def pass_items(p):
    """Contenu d'un pass en progression : [(texte, hérité)] avec « Tout le Pass X » en tête."""
    if 'pmap' not in g:
        g.pmap = {x.code: x for x in Pass.query.all()}
    return pricing.features(p, g.pmap)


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
    cam = '(self)' if request.path == ADMIN + '/scan' else '()'     # caméra : page de scan uniquement
    r.headers['Permissions-Policy'] = (f'camera={cam}, microphone=(), geolocation=(), payment=(), usb=(), '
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
        audience=blocks('audience'), apports=blocks('apport'), remaining=max(capacity() - places_taken(), 0),
        tiers=pass_options()[0])


@app.get('/a-propos')
def about():
    return render_template('about.html', slides=slides('apropos'),
                           objectives=Objective.query.order_by(Objective.ordre, Objective.id).all())


@app.get('/programme')
def programme():
    return render_template('programme.html', slides=slides('programme'), slots=Slot.query.order_by(Slot.ordre, Slot.id).all())


# ---------------------------------------------------------------- Intervenants : pages de profil
# Aucune colonne ajoutée : le slug est calculé à partir du nom (voir slugify / speaker_slugs).
SLOT_LABELS = {'red': 'Red Team', 'blue': 'Blue Team', 'panel': 'Panel', 'pause': 'Pause',
               'ouverture': 'Ouverture', 'accueil': 'Accueil', 'autre': 'Programme'}
_TITLES = {'dr', 'pr', 'prof', 'professeur', 'm', 'mr', 'mme', 'mlle', 'ing', 'me', 'mrs', 'ms'}


def fold(text_):
    """Minuscules, sans accents, ponctuation remplacée par des espaces."""
    t = unicodedata.normalize('NFKD', text_ or '')
    t = ''.join(c for c in t if not unicodedata.combining(c)).lower()
    return re.sub(r'[^a-z0-9]+', ' ', t).strip()


def slugify(text_):
    return fold(text_).replace(' ', '-')[:80].strip('-')


def speaker_slugs():
    """(liste ordonnée par id, {id: slug}). Le plus ancien intervenant garde le slug simple ;
    en cas d'homonymie les suivants reçoivent « -<id> ». Stable : changer l'ordre d'affichage
    ne modifie jamais une URL partagée."""
    if 'spk' not in g:
        rows = Speaker.query.order_by(Speaker.id).all()
        used, slugs = set(), {}
        for sp in rows:
            slug = slugify(sp.nom) or 'intervenant'
            if slug in used:
                slug = f'{slug}-{sp.id}'
            used.add(slug)
            slugs[sp.id] = slug
        g.spk = (rows, slugs)
    return g.spk


@app.template_global()
def speaker_slug(sp):
    return speaker_slugs()[1].get(sp.id, str(sp.id))


def speaker_sessions(sp, slots):
    """Créneaux du programme qui mentionnent l'intervenant (titre ou description).
    Correspondance automatique : le nom complet, ou tous les mots du nom (hors Dr/M./Mme…)."""
    tokens = [w for w in fold(sp.nom).split() if w not in _TITLES and len(w) >= 2]
    if not tokens:
        return []
    full = ' '.join(fold(sp.nom).split())
    out = []
    for sl in slots:
        hay = f' {fold(sl.titre)} {fold(sl.description)} '
        if f' {full} ' in hay or (len(tokens) >= 2 and all(f' {w} ' in hay for w in tokens if len(w) >= 3)):
            out.append(sl)
    return out


@app.get('/intervenants')
def speakers():
    return render_template('speakers.html', speakers=Speaker.query.order_by(Speaker.ordre, Speaker.id).all())


@app.get('/intervenant/<slug>')
def speaker(slug):
    rows, slugs = speaker_slugs()
    by_slug = {v: k for k, v in slugs.items()}
    sp_id = by_slug.get(slug)
    if sp_id is None:
        # ancien lien après renommage : « …-<id> » redirige vers l'adresse actuelle
        m = re.search(r'-(\d{1,9})$', slug)
        if m and int(m.group(1)) in slugs:
            return redirect(url_for('speaker', slug=slugs[int(m.group(1))]), 301)
        abort(404)
    sp = next(x for x in rows if x.id == sp_id)
    ordered = Speaker.query.order_by(Speaker.ordre, Speaker.id).all()
    i = next(k for k, x in enumerate(ordered) if x.id == sp.id)
    sessions = speaker_sessions(sp, Slot.query.order_by(Slot.ordre, Slot.id).all())
    return render_template('speaker.html', s=sp, slug=slug, sessions=sessions, labels=SLOT_LABELS,
                           prev=ordered[i - 1] if i > 0 else None,
                           nxt=ordered[i + 1] if i < len(ordered) - 1 else None)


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
    if request.method != 'POST':
        pre = {k: v for k in ('pass', 'categorie', 'quantite') if (v := request.args.get(k, '')[:20])}
        return render_template('register.html', opts=opts, early=early, closed=closed, remaining=left, f=pre, maxq=max_quantity())
    f = request.form
    if f.get('website'):
        return redirect(url_for('register'))
    errors = []
    nom, prenom = f.get('nom', '').strip()[:80], f.get('prenom', '').strip()[:80]
    email = f.get('email', '').strip().lower()
    tel = re.sub(r'[\s.\-()]', '', f.get('telephone', ''))
    cat = f.get('categorie')
    orga = f.get('organisation', '').strip()[:120]
    choice = next((o for o in opts if o['p'].code == f.get('pass')), None)
    qty, qerr = pricing.parse_qty(f.get('quantite', '1'), max_quantity())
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
    if qerr:
        errors.append(qerr)
    q = None
    if choice and cat in ('etudiant', 'pro') and qty:
        # Le prix vient exclusivement de la base : aucun montant du navigateur n'est lu.
        q = pricing.quote(choice['p'], cat, qty, early, group_tariffs())
        if q is None:
            errors.append('Ce pass n’est pas disponible pour ce tarif.')
        elif choice['p'].code == 'entreprise' and not orga:
            errors.append('Le nom de l’entreprise est obligatoire pour le Pack Entreprise (facture pro forma).')
        elif Registration.query.filter(Registration.email == email, Registration.pass_code == choice['p'].code,
                                       Registration.statut != 'annule').first():
            errors.append('Une réservation existe déjà pour cet email avec ce pass. Modifiez la quantité ou contactez-nous.')
    if not errors:
        p = choice['p']
        lock_registrations()
        # Contrôle des limites DANS le verrou : places globales puis capacité du pass.
        seats = q.quantite * p.places
        if seats > max(capacity() - places_taken(), 0):
            errors.append('Il ne reste pas assez de places pour cette quantité.')
        else:
            st = pass_stats()[p.code]
            if st['left'] is not None and q.quantite > st['left']:
                errors.append(f'Il ne reste que {st["left"]} pass {p.nom}.' if st['left'] else f'Le pass {p.nom} est complet.')
        if not errors:
            reg = Registration(id=new_ref(), nom=nom, prenom=prenom, email=email, telephone=tel,
                               pass_code=p.code, categorie=cat, organisation=orga,
                               quantite=q.quantite, montant_unitaire=q.unit, montant_total=q.total, montant=q.total,
                               tarif_applique=q.tarif, places=seats, token=secrets.token_hex(16))
            db.session.add(reg)
            db.session.commit()
            audit('registration_created', ref=reg.id, pass_code=p.code, qty=q.quantite, total=q.total)
            return redirect(url_for('ticket', ref=reg.id, k=reg.token))
        db.session.rollback()
    for e in errors:
        flash(e, 'err')
    return render_template('register.html', opts=opts, early=early, closed=closed, remaining=left, f=request.form, maxq=max_quantity())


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


def role_required(*roles):
    """Accès réservé à certains rôles. 'admin' : tout ; 'scanner' : uniquement le contrôle des billets."""
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **k):
            user = current_admin()
            if not user:
                if session.get('uid'):
                    audit('session_expired_or_revoked')
                session.clear()
                return redirect(url_for('admin_login'))
            role = user.role or 'admin'
            if role not in roles:
                audit('forbidden_role', logging.WARNING, user=fp(user.username), role=role, path=request.path)
                if role == 'scanner':
                    return redirect(url_for('admin_scan'))
                abort(403)
            g.admin = user
            session['ts'] = time.time()
            return fn(*a, **k)
        return wrapper
    return deco


admin_required = role_required('admin')
staff_required = role_required('admin', 'scanner')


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
                           by_pass=[(names.get(c, c), n, m or 0) for c, n, m in by_pass], stats=list(pass_stats().values()),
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
    for arg, op in (('qte', '__eq__'), ('qmin', '__ge__'), ('qmax', '__le__')):
        raw = request.args.get(arg, '').strip()
        if raw.isascii() and raw.isdigit() and len(raw) < 6:
            q = q.filter(getattr(Registration.quantite, op)(int(raw)))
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
    w.writerow(['Référence', 'Nom', 'Prénom', 'Email', 'WhatsApp', 'Pass', 'Tarif', 'Tarif appliqué', 'Organisation',
                'Quantité', 'Montant unitaire FCFA', 'Montant total FCFA', 'Statut', 'Date'])
    for r in reg_query().all():
        w.writerow([csv_safe(x) for x in (r.id, r.nom, r.prenom, r.email, r.telephone, r.pass_code, r.categorie,
                                          r.tarif_applique or 'standard', r.organisation, r.quantite or 1,
                                          r.montant_unitaire if r.montant_unitaire is not None else r.montant,
                                          r.montant_total if r.montant_total is not None else r.montant,
                                          r.statut, fmt_dt(r.created_at))])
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
    'pass': dict(model=Pass, title='Pass et tarifs', cols=['code', 'nom', 'price_student', 'price_early', 'price_pro', 'price_pro_early', 'capacite', 'parent_code', 'places', 'actif'], order=(Pass.ordre, Pass.id),
                 fields=[F('code', 'Code (minuscules, sans espace)', req=True), F('nom', 'Nom', req=True), F('description', 'Accroche'),
                         F('parent_code', 'Inclut tout le pass (code du pass précédent, ex. recon ; vide = aucun)', null=True),
                         F('features', 'Avantages propres à ce pass (une ligne par élément ; la ligne « Tout le Pass … » est ajoutée automatiquement)', 'textarea'),
                         F('price_student', 'Étudiant · prix standard (FCFA)', 'number', null=True),
                         F('price_early', 'Étudiant · prix Early Bird (FCFA)', 'number', null=True),
                         F('price_pro', 'Professionnel · prix standard (FCFA)', 'number', null=True),
                         F('price_pro_early', 'Professionnel · prix Early Bird (FCFA, vide = pas d’Early Bird pro)', 'number', null=True),
                         F('capacite', 'Capacité : nombre maximum de pass vendables (vide = illimité)', 'number', null=True),
                         F('places', 'Places physiques consommées par pass vendu (3 pour le Pack Entreprise)', 'number', req=True), F('ordre', 'Ordre', 'number'),
                         F('actif', 'Visible et réservable', 'bool')]),
    'tarifs-groupe': dict(model=GroupTariff, title='Tarifs de groupe (prix par personne)', cols=['pass_code', 'min_qty', 'categorie', 'prix', 'actif'], order=(GroupTariff.pass_code, GroupTariff.min_qty),
                          fields=[F('pass_code', 'Code du pass (ex. recon)', req=True), F('min_qty', 'À partir de (quantité)', 'number', req=True),
                                  F('categorie', 'S’applique à', 'select', True, ('tous', 'etudiant', 'pro')),
                                  F('prix', 'Prix par personne (FCFA)', 'number', req=True), F('actif', 'Actif', 'bool')]),
}


def validate_entity(ent, obj):
    """Contrôles métier à l'enregistrement (en plus des types) : empêche les tarifs incohérents."""
    if ent == 'pass':
        for n in ('price_early', 'price_student', 'price_pro', 'price_pro_early', 'capacite'):
            v = getattr(obj, n)
            if v is not None and v < 0:
                raise ValueError('Les prix et la capacité ne peuvent pas être négatifs.')
        if (obj.places or 0) < 1:
            raise ValueError('Un pass consomme au moins 1 place.')
        if obj.parent_code:
            if obj.parent_code == obj.code:
                raise ValueError('Un pass ne peut pas s’inclure lui-même.')
            seen, cur = {obj.code}, Pass.query.filter_by(code=obj.parent_code).first()
            if not cur:
                raise ValueError('Le pass inclus est introuvable (vérifiez son code).')
            while cur and cur.parent_code:
                if cur.parent_code in seen:
                    raise ValueError('Boucle détectée dans la progression des pass.')
                seen.add(cur.code)
                cur = Pass.query.filter_by(code=cur.parent_code).first()
    elif ent == 'tarifs-groupe':
        if obj.min_qty < 2:
            raise ValueError('Un tarif de groupe commence à 2 personnes minimum.')
        if obj.prix < 0:
            raise ValueError('Le prix ne peut pas être négatif.')
        if not Pass.query.filter_by(code=obj.pass_code).first():
            raise ValueError('Code de pass inconnu.')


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
                if n in ('code', 'pass_code', 'parent_code'):
                    val = re.sub(r'[^a-z0-9_-]', '', val.lower()) or (None if fld['null'] else '')
            if fld['req'] and val in ('', None):
                raise ValueError(f'« {fld["label"]} » est obligatoire.')
            setattr(obj, n, val)
        validate_entity(ent, obj)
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


# kind : image | video | both (photo OU vidéo, au choix de l'administrateur)
MEDIA = {'media_logo': ('Logo', 'image'), 'media_hero': ('Vidéo d’accueil (hero.mp4)', 'video'),
         'media_ticker': ('Page Inscription : photo ou vidéo de fond', 'both'),
         'media_page_apropos': ('Page À propos : photo ou vidéo de fond', 'both'),
         'media_page_intervenants': ('Pages Intervenants (liste et profils) : photo ou vidéo de fond', 'both'),
         'media_page_programme': ('Page Programme : photo ou vidéo de fond', 'both'),
         'media_page_partenaires': ('Page Partenaires : photo ou vidéo de fond', 'both'),
         'media_page_contact': ('Page Contact : photo ou vidéo de fond', 'both')}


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
                kind = MEDIA[key][1]
                if kind == 'both':
                    kind = 'video' if Path(file.filename or '').suffix.lower() == '.mp4' else 'image'
                new = save_image(file, 1920 if MEDIA[key][1] == 'both' else 1200) if kind == 'image' else save_video(file, key[6:])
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


# ---------- Contrôle d'accès : scan des billets (équipe d'accueil) ----------
REF_RE = re.compile(r'TCC-\d{4}-[A-Z0-9]{4}')


def _scan_ref(raw):
    """Extrait la référence d'un QR (URL /verifier/<ref>), d'une référence complète ou de ses 4 derniers caractères."""
    raw = (raw or '').strip().upper()[:300]
    m = REF_RE.search(raw)
    if m:
        return m.group(0)
    if re.fullmatch(r'[A-Z0-9]{4}', raw):
        return f'TCC-{datetime.now().year}-{raw}'
    return None


@app.get(f'{ADMIN}/scan')
@staff_required
def admin_scan():
    return render_template('admin/scan.html')


@app.post(f'{ADMIN}/scan/check')
@staff_required
@limiter.limit('240 per minute', key_func=lambda: 'scan:' + str(session.get('uid', '-')))
def admin_scan_check():
    data = request.get_json(silent=True) or {}
    ref = _scan_ref(data.get('code') if isinstance(data, dict) else '')
    r = db.session.get(Registration, ref) if ref else None
    if not r:
        audit('scan', ref=ref or '-', result='unknown', by=g.admin.id)
        return jsonify(state='unknown', title='ACCÈS REFUSÉ', message='Billet introuvable. Ce QR code ne correspond à aucune réservation.')
    p = Pass.query.filter_by(code=r.pass_code).first()
    info = dict(ref=r.id, name=f'{r.nom.upper()} {r.prenom}', pass_name=p.nom if p else r.pass_code,
                category='Étudiant' if r.categorie == 'etudiant' else 'Professionnel',
                quantity=r.quantite or 1, organisation=r.organisation or '')
    table = {
        'confirme': ('valid', 'ACCÈS AUTORISÉ', 'Billet valide. Le participant peut entrer.'),
        'en_attente': ('pending', 'EN ATTENTE DE VALIDATION',
                       'Paiement non confirmé. Veuillez patienter : ne pas laisser entrer avant validation.'),
        'annule': ('cancelled', 'ACCÈS REFUSÉ', 'Réservation annulée. Ce billet n’est plus valable.'),
    }
    state, title, message = table.get(r.statut, ('unknown', 'ACCÈS REFUSÉ', 'Statut inconnu.'))
    audit('scan', ref=r.id, result=state, by=g.admin.id)
    return jsonify(state=state, title=title, message=message, **info)


# ---------- Équipe d'accueil : comptes « scan seulement » ----------
USERNAME_RE = re.compile(r'[A-Za-z0-9._-]{3,40}')


def _gen_password():
    alpha = 'abcdefghjkmnpqrstuvwxyz23456789'
    return '-'.join(''.join(secrets.choice(alpha) for _ in range(4)) for _ in range(4))


@app.get(f'{ADMIN}/equipe')
@admin_required
def admin_team():
    return render_template('admin/team.html', staff=AdminUser.query.filter_by(role='scanner').order_by(AdminUser.username).all(),
                           cred=None)


@app.post(f'{ADMIN}/equipe/creer')
@admin_required
@limiter.limit('30 per hour')
def admin_team_create():
    uname = request.form.get('username', '').strip()
    pw = request.form.get('password', '')
    err = None
    if not USERNAME_RE.fullmatch(uname):
        err = 'Identifiant : 3 à 40 caractères (lettres, chiffres, point, tiret, souligné).'
    elif AdminUser.query.filter_by(username=uname).first():
        err = 'Cet identifiant existe déjà.'
    elif pw and len(pw) < 12:
        err = 'Mot de passe trop court (12 caractères minimum), ou laissez vide pour en générer un.'
    if err:
        flash(err, 'err')
        return redirect(url_for('admin_team'))
    generated = not pw
    pw = pw or _gen_password()
    db.session.add(AdminUser(username=uname, password_hash=ph.hash(pw), role='scanner'))
    db.session.commit()
    audit('scanner_created', admin=g.admin.id, user=fp(uname))
    return render_template('admin/team.html', staff=AdminUser.query.filter_by(role='scanner').order_by(AdminUser.username).all(),
                           cred=dict(username=uname, password=pw, generated=generated))


@app.post(f'{ADMIN}/equipe/<int:uid>/mot-de-passe')
@admin_required
@limiter.limit('30 per hour')
def admin_team_reset(uid):
    u = db.session.get(AdminUser, uid)
    if not u or u.role != 'scanner':
        abort(404)
    pw = _gen_password()
    u.password_hash = ph.hash(pw)          # invalide aussi ses sessions en cours
    db.session.commit()
    audit('scanner_password_reset', admin=g.admin.id, user=fp(u.username))
    return render_template('admin/team.html', staff=AdminUser.query.filter_by(role='scanner').order_by(AdminUser.username).all(),
                           cred=dict(username=u.username, password=pw, generated=True, reset=True))


@app.post(f'{ADMIN}/equipe/<int:uid>/supprimer')
@admin_required
def admin_team_delete(uid):
    u = db.session.get(AdminUser, uid)
    if not u or u.role != 'scanner':
        abort(404)
    audit('scanner_deleted', admin=g.admin.id, user=fp(u.username))
    db.session.delete(u)
    db.session.commit()
    flash('Compte supprimé.', 'ok')
    return redirect(url_for('admin_team'))


# ---------- Billets téléchargeables (réservations confirmées) ----------
def _ticket_image(r):
    p = Pass.query.filter_by(code=r.pass_code).first()
    return tickets.render_ticket(r, p.nom if p else r.pass_code, settings(),
                                 url_for('verify', ref=r.id, _external=True))


def _ticket_name(r, ext):
    base = re.sub(r'[^A-Za-z0-9]+', '-', f'{r.nom} {r.prenom}'.encode('ascii', 'ignore').decode()).strip('-')
    return f'Billet-{r.id}-{base}.{ext}' if base else f'Billet-{r.id}.{ext}'


@app.get(f'{ADMIN}/inscriptions/<ref>/billet.<fmt>')
@admin_required
@limiter.limit('300 per hour')
def admin_ticket(ref, fmt):
    r = db.session.get(Registration, ref) or abort(404)
    if fmt not in ('png', 'pdf'):
        abort(404)
    if r.statut != 'confirme':
        flash('Seuls les billets des réservations confirmées peuvent être téléchargés.', 'err')
        return redirect(url_for('admin_regs'))
    img = _ticket_image(r)
    buf = tickets.to_png(img) if fmt == 'png' else tickets.to_pdf(img, f'Billet {r.id}')
    audit('ticket_download', admin=g.admin.id, ref=r.id, fmt=fmt)
    return send_file(buf, mimetype='image/png' if fmt == 'png' else 'application/pdf', as_attachment=True,
                     download_name=_ticket_name(r, fmt), max_age=0)


@app.get(f'{ADMIN}/inscriptions/billets.zip')
@admin_required
@limiter.limit('10 per hour')
def admin_tickets_zip():
    rows = Registration.query.filter_by(statut='confirme').order_by(Registration.created_at).all()
    if not rows:
        flash('Aucune réservation confirmée pour le moment.', 'err')
        return redirect(url_for('admin_regs'))
    fmt = 'pdf' if request.args.get('fmt') == 'pdf' else 'png'
    tmp = tempfile.SpooledTemporaryFile(max_size=32 * 1024 * 1024)
    with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_STORED) as zf:
        for r in rows:
            img = _ticket_image(r)
            data = (tickets.to_png(img) if fmt == 'png' else tickets.to_pdf(img, f'Billet {r.id}')).getvalue()
            zf.writestr(_ticket_name(r, fmt), data)
    tmp.seek(0)
    audit('tickets_zip', admin=g.admin.id, count=len(rows), fmt=fmt)
    return send_file(tmp, mimetype='application/zip', as_attachment=True,
                     download_name=f'Billets-confirmes-{datetime.now():%Y%m%d-%H%M}.zip', max_age=0)


# ---------- Sauvegarde : export / import complet du site ----------
def _reauth(user):
    """Mot de passe (et code MFA si activé) exigés avant une action destructrice."""
    ok = True
    try:
        ph.verify(user.password_hash, request.form.get('password', ''))
    except (VerificationError, InvalidHashError):
        ok = False
    if user.totp_secret:
        step = mfa.check(mfa.decrypt(user.totp_secret, app.config['SECRET_KEY']),
                         request.form.get('code', ''), user.totp_last_step)
        if step is None:
            return False
        user.totp_last_step = step
    return ok


@app.get(f'{ADMIN}/sauvegarde')
@admin_required
def admin_backup():
    return render_template('admin/backup.html', mfa_on=bool(g.admin.totp_secret),
                           max_mb=int(os.environ.get('BACKUP_MAX_MB', '600')))


@app.post(f'{ADMIN}/sauvegarde/export')
@admin_required
@limiter.limit('10 per hour')
def admin_backup_export():
    personal = request.form.get('personal') == '1'
    try:
        path, manifest = backup.build_archive(storage, include_personal=personal)
    except Exception:
        app.logger.exception('backup export failed')
        flash('Export impossible. Consultez les journaux du serveur.', 'err')
        return redirect(url_for('admin_backup'))
    audit('backup_export', logging.WARNING, admin=g.admin.id, personal=int(personal), media=manifest['media'])
    name = f'masterclass-sauvegarde-{datetime.now():%Y%m%d-%H%M}.zip'
    resp = send_file(path, mimetype='application/zip', as_attachment=True, download_name=name, max_age=0)
    resp.headers['Cache-Control'] = 'no-store'
    resp.call_on_close(lambda: os.path.exists(path) and os.unlink(path))
    return resp


@app.post(f'{ADMIN}/sauvegarde/import')
@admin_required
@limiter.limit('5 per hour')
def admin_backup_import():
    file = request.files.get('file')
    if request.form.get('confirm', '').strip().upper() != 'REMPLACER':
        flash('Tapez REMPLACER pour confirmer.', 'err')
    elif not file or not file.filename:
        flash('Choisissez le fichier .zip de sauvegarde.', 'err')
    elif not _reauth(g.admin):
        audit('backup_import_refused', logging.WARNING, admin=g.admin.id)
        flash('Mot de passe ou code incorrect.', 'err')
    else:
        personal = request.form.get('personal') == '1'
        try:
            res = backup.restore_archive(file.stream, storage, include_personal=personal)
        except backup.BackupError as e:
            audit('backup_import_failed', logging.WARNING, admin=g.admin.id)
            flash(f'Import refusé : {e}', 'err')
        except Exception:
            app.logger.exception('backup import failed')
            flash('Import impossible. Consultez les journaux du serveur.', 'err')
        else:
            audit('backup_import', logging.WARNING, admin=g.admin.id, media=res['media'], personal=int(res['personal']))
            n = sum(res['counts'].values())
            msg = f'Import terminé : {n} élément(s) et {res["media"]} média(s) restaurés.'
            if res['missing']:
                msg += f' {len(res["missing"])} média(s) cités par les données manquaient dans l’archive.'
            flash(msg, 'ok')
    return redirect(url_for('admin_backup'))


@app.cli.command('export-site')
@click.argument('output')
@click.option('--personal', is_flag=True, help='Inclure inscriptions et messages (données personnelles).')
def export_site(output, personal):
    """Exporte tout le site (contenu + médias) dans un fichier .zip."""
    path, m = backup.build_archive(storage, include_personal=personal)
    shutil.move(path, output)
    click.echo(f'Archive écrite : {output} ({m["media"]} média(s)).')


@app.cli.command('import-site')
@click.argument('archive')
@click.option('--personal', is_flag=True, help='Restaurer aussi inscriptions et messages si présents.')
@click.option('--yes', is_flag=True, help='Confirmer le remplacement du contenu.')
def import_site(archive, personal, yes):
    """Remplace le contenu du site par celui d'une archive .zip."""
    if not yes:
        raise click.ClickException('Ajoutez --yes : le contenu actuel du site sera remplacé.')
    try:
        with open(archive, 'rb') as f:
            res = backup.restore_archive(f, storage, include_personal=personal)
    except backup.BackupError as e:
        raise click.ClickException(str(e))
    click.echo(f'Import terminé : {sum(res["counts"].values())} élément(s), {res["media"]} média(s).')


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
        'users_admin': (('totp_secret', 'VARCHAR(255)'), ('totp_last_step', 'BIGINT'),
                        ('role', "VARCHAR(12) NOT NULL DEFAULT 'admin'")),
        # Refonte inscriptions / pass : colonnes ajoutées sans toucher aux données existantes.
        'passes': (('price_pro_early', 'INTEGER'), ('parent_code', 'VARCHAR(20)'), ('capacite', 'INTEGER')),
        'inscriptions': (('quantite', 'INTEGER NOT NULL DEFAULT 1'), ('montant_unitaire', 'INTEGER'),
                         ('montant_total', 'INTEGER'), ('tarif_applique', 'VARCHAR(12)')),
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


def migrate_data():
    """Reprise des données existantes, idempotente (chaque étape est repérée par un marqueur).
    Les anciennes inscriptions restent valides : quantité 1, unitaire = total = ancien montant."""
    db.session.execute(text('UPDATE inscriptions SET montant_unitaire = montant WHERE montant_unitaire IS NULL'))
    db.session.execute(text('UPDATE inscriptions SET montant_total = montant WHERE montant_total IS NULL'))
    db.session.execute(text("UPDATE inscriptions SET tarif_applique = 'standard' WHERE tarif_applique IS NULL"))
    db.session.commit()

    def done(key):
        return db.session.get(Setting, key) is not None

    def mark(key):
        db.session.add(Setting(key=key, value='1'))

    if not done('_mig_pass_v2'):
        by = {p.code: p for p in Pass.query.all()}
        for code, d in PASS_DEFAULTS_BY_CODE.items():
            p = by.get(code)
            if not p:
                continue
            if p.parent_code is None and d['parent_code'] in by:
                p.parent_code = d['parent_code']
            if p.capacite is None:
                p.capacite = d['capacite']
            # Contenu remplacé seulement s'il est encore celui d'origine (jamais une édition de l'admin).
            if (p.features or '').strip() == LEGACY_FEATURES.get(code, '').strip():
                p.features = d['features']
        mark('_mig_pass_v2')
    if not done('_mig_groupes_v1'):
        have = {g.pass_code for g in GroupTariff.query.all()}
        codes = {p.code for p in Pass.query.all()}
        for g in GROUP_TARIFFS:
            if g['pass_code'] in codes and g['pass_code'] not in have:
                db.session.add(GroupTariff(**g))
        mark('_mig_groupes_v1')
    db.session.commit()


with app.app_context():
    db.create_all()
    ensure_columns()
    seed()
    migrate_data()

if __name__ == '__main__':
    app.run(debug=False, host='127.0.0.1', port=5000)
