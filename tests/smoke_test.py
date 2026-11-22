"""
Tests de non-régression et de sécurité. Lancer :  python tests/smoke_test.py
Chaque scénario tourne dans un sous-processus avec sa propre base temporaire (rien n'est modifié dans instance/).
"""
import io
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PW = 'Un-Mot-De-Passe-Solide-2026'


def run(code, **env):
    tmp = tempfile.mkdtemp()
    e = {**os.environ, 'DATABASE_URL': f'sqlite:///{tmp}/t.db', 'UPLOADS_DIR': f'{tmp}/up', 'APP_ENV': 'development'}
    for k in ('SECRET_KEY', 'REDIS_URL', 'ADMIN_PREFIX', 'S3_BUCKET', 'STORAGE_BACKEND'):
        e.pop(k, None)
    e.update(env)
    p = subprocess.run([sys.executable, '-c', code], cwd=ROOT, env=e, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr)


PRELUDE = '''
import io, re, struct, time
from app import app, db, ph
from models import AdminUser
c = app.test_client()
def tok(path):
    return re.search(r'name="csrf_token" value="([^"]+)"', c.get(path).get_data(True)).group(1)
def login(prefix='admin', user='root', pw="%s"):
    return c.post(f'/{prefix}/login', data={'username': user, 'password': pw, 'csrf_token': tok(f'/{prefix}/login')})
with app.app_context():
    db.session.add(AdminUser(username='root', password_hash=ph.hash("%s"))); db.session.commit()
def box(t, payload=b''):
    return struct.pack('>I', 8 + len(payload)) + t + payload
MP4 = box(b'ftyp', b'isom\\0\\0\\2\\0isomiso2') + box(b'moov') + box(b'mdat', b'\\0' * 64)
def png():
    from PIL import Image
    b = io.BytesIO(); Image.new('RGB', (40, 40), 'red').save(b, 'PNG'); return b.getvalue()
''' % (PW, PW)

TESTS = {}


def test(fn):
    TESTS[fn.__name__] = fn
    return fn


@test
def public_pages():
    rc, out = run(PRELUDE + '''
for p in ['/', '/a-propos', '/programme', '/intervenants', '/partenaires', '/contact', '/inscription', '/healthz']:
    assert c.get(p).status_code == 200, p
r = c.get('/'); h = r.headers
assert h['X-Content-Type-Options'] == 'nosniff' and h['X-Frame-Options'] == 'DENY'
assert 'Strict-Transport-Security' not in h          # pas de HSTS en HTTP local
assert c.get('/admin', follow_redirects=False).status_code == 302
print('ok')''')
    return rc == 0, out


@test
def auth_and_enumeration():
    rc, out = run(PRELUDE + '''
r1 = login(user='root', pw='faux'); r2 = login(user='inconnu', pw='faux')
assert r1.status_code == r2.status_code == 200
assert 'Identifiants incorrects' in r1.get_data(True) and 'Identifiants incorrects' in r2.get_data(True)
# sans jeton CSRF : refusé
assert c.post('/admin/login', data={'username': 'root', 'password': "%s"}).status_code == 400
r = login(); assert r.status_code == 302 and r.headers['Location'].endswith('/admin')
assert c.get('/admin').status_code == 200
# brute force par compte : 10 essais / 15 min
for i in range(12): r = login(pw='x%%d' %% i)
assert r.status_code == 429, r.status_code
print('ok')''' % PW)
    return rc == 0, out


@test
def session_revoked_when_password_changes():
    rc, out = run(PRELUDE + '''
login(); assert c.get('/admin').status_code == 200
with app.app_context():
    u = AdminUser.query.first(); u.password_hash = ph.hash('Autre-Mot-De-Passe-2026!'); db.session.commit()
assert c.get('/admin').status_code == 302
c2 = app.test_client(); login(); 
print('ok')''')
    return rc == 0, out


@test
def mfa_flow():
    rc, out = run(PRELUDE + '''
import pyotp, mfa
login()
page = c.get('/admin/securite').get_data(True)
secret = re.search(r'<code>([A-Z2-7]+)</code>', page).group(1)
t = pyotp.TOTP(secret)
bad = c.post('/admin/securite', data={'action': 'enable', 'code': '000000', 'csrf_token': tok('/admin/securite')})
with app.app_context(): assert AdminUser.query.first().totp_secret is None
code = t.now()
c.post('/admin/securite', data={'action': 'enable', 'code': code, 'csrf_token': tok('/admin/securite')})
with app.app_context():
    stored = AdminUser.query.first().totp_secret
    assert stored and secret not in stored          # chiffré au repos
# nouvelle connexion : mot de passe seul ne suffit plus
c = app.test_client()
r = login(); assert r.headers['Location'].endswith('/admin/mfa'), r.headers
other = app.test_client(); assert '/login' in other.get('/admin').headers['Location']   # pas d'accès sans le 2e facteur
# code faux
r = c.post('/admin/mfa', data={'code': '123456', 'csrf_token': tok('/admin/mfa')}); assert r.status_code == 200
# rejeu du code déjà utilisé à l'activation : refusé
r = c.post('/admin/mfa', data={'code': code, 'csrf_token': tok('/admin/mfa')}); assert r.status_code == 200, 'rejeu accepté'
# code du pas suivant : accepté
nxt = t.at(time.time() + 30)
r = c.post('/admin/mfa', data={'code': nxt, 'csrf_token': tok('/admin/mfa')}); assert r.status_code == 302, r.status_code
assert c.get('/admin').status_code == 200
print('ok')''')
    return rc == 0, out


@test
def uploads():
    rc, out = run(PRELUDE + '''
login()
def up(name, data, key='media_logo', field='file'):
    t = tok('/admin/medias')
    return c.post('/admin/medias', data={'key': key, field: (io.BytesIO(data), name), 'csrf_token': t}, content_type='multipart/form-data', follow_redirects=True).get_data(True)
# 1. vraie image -> acceptée, réencodée en WebP
assert 'Média mis à jour' in up('logo.png', png())
# 2. script PHP/HTML déguisé en image -> refusé
assert 'invalide' in up('x.jpg', b'<?php system($_GET[1]); ?>')
assert 'invalide' in up('x.png', b'<script>alert(1)</script>')
# 3. polyglotte : vraie PNG + script collé à la fin -> accepté mais le script est supprimé (réencodage)
assert 'Média mis à jour' in up('p.png', png() + b'<script>alert(1)</script>')
import glob, os
for f in glob.glob(os.environ['UPLOADS_DIR'] + '/images/*.webp'):
    d = open(f, 'rb').read(); assert d[:4] == b'RIFF' and b'<script' not in d and b'<?php' not in d
# 4. mauvaise extension
assert 'invalide' in up('x.svg', png()); assert 'invalide' in up('x.html', png())
# 5. vidéo : MP4 valide ok ; script renommé .mp4 refusé ; MP4 + code collé après refusé ; ftyp seul refusé
assert 'Média mis à jour' in up('v.mp4', MP4, key='media_hero')
assert 'MP4' in up('v.mp4', b'<html><script>alert(1)</script></html>' + b'\\0' * 100, key='media_hero')
assert 'MP4' in up('v.mp4', MP4 + b'<script>alert(1)</script>', key='media_hero')
assert 'MP4' in up('v.mp4', b'\\0\\0\\0\\x18ftypisom' + b'\\0' * 40, key='media_hero')
assert 'MP4' in up('v.exe', MP4, key='media_hero')
# 6. service des médias : liste stricte
from models import Setting
with app.app_context(): name = db.session.get(Setting, 'media_hero').value
r = c.get('/media/' + name); assert r.status_code == 200 and r.mimetype == 'video/mp4'
assert c.get('/media/' + name, headers={'Range': 'bytes=0-7'}).status_code == 206
for bad in ['../app.py', '..%2fapp.py', 'images/../../app.py', 'secret.key', 'images/x.php', '%2e%2e/app.py']:
    assert c.get('/media/' + bad).status_code == 404, bad
print('ok')''')
    return rc == 0, out


@test
def page_media():
    rc, out = run(PRELUDE + '''
login()
pages = {'media_page_apropos': '/a-propos', 'media_page_intervenants': '/intervenants', 'media_page_programme': '/programme',
         'media_page_partenaires': '/partenaires', 'media_page_contact': '/contact', 'media_ticker': '/inscription'}
def up(key, name, data):
    t = tok('/admin/medias')
    return c.post('/admin/medias', data={'key': key, 'file': (io.BytesIO(data), name), 'csrf_token': t}, content_type='multipart/form-data', follow_redirects=True).get_data(True)
# sans média : aucune balise de fond ajoutée
for k, url in pages.items():
    h = c.get(url).get_data(True); assert 'class="bgm"' not in h, url
# photo puis vidéo sur chaque page
for k, url in pages.items():
    assert 'Média mis à jour' in up(k, 'p.png', png()), k
    h = c.get(url).get_data(True); assert 'class="bgm"' in h and 'page-hero vid' in h, url
    assert 'Média mis à jour' in up(k, 'v.mp4', MP4), k
    h = c.get(url).get_data(True); assert 'class="bgm"' not in h and '<video' in h and 'page-hero vid' in h, url
# le profil d'un intervenant reprend le fond de la page Intervenants, sans titres Biographie / Interventions
from models import Speaker
with app.app_context():
    db.session.add(Speaker(nom='Jean Test', role='Pentester', bio='Une bio.')); db.session.commit()
h = c.get('/intervenant/jean-test').get_data(True)
assert 'page-hero sp-hero vid' in h and '<video' in h
assert 'Biographie' not in h and '>Interventions<' not in h and 'class="sp-h"' not in h
# formats refusés
assert 'invalide' in up('media_page_contact', 'x.svg', png())
assert 'MP4' in up('media_page_contact', 'v.mp4', b'<script>alert(1)</script>')
print('ok')''')
    return rc == 0, out


@test
def public_body_limit_and_ticket():
    rc, out = run(PRELUDE + '''
r = c.post('/contact', data={'nom': 'a', 'email': 'a@b.co', 'message': 'x' * 100000, 'csrf_token': tok('/contact')})
assert r.status_code == 413, r.status_code
# XSS stocké : le contact est échappé côté admin
c.post('/contact', data={'nom': '<script>alert(1)</script>', 'email': 'a@b.co', 'message': '<img src=x onerror=alert(1)>', 'csrf_token': tok('/contact')})
login(); page = c.get('/admin/messages').get_data(True)
assert '<script>alert(1)</script>' not in page and 'onerror=alert' not in page.replace('&lt;img src=x onerror=alert(1)&gt;', '')
# ticket : « k » non-ASCII ne provoque plus d'erreur 500
from models import Registration
with app.app_context():
    db.session.add(Registration(id='TCC-2026-TEST', nom='A', prenom='B', email='a@b.co', telephone='+22890000000', pass_code='recon', categorie='etudiant', montant=1, token='a' * 32)); db.session.commit()
assert c.get('/ticket/TCC-2026-TEST?k=é').status_code == 404
assert c.get('/ticket/TCC-2026-TEST?k=' + 'a' * 32).status_code == 200
# redirection ouverte via « back »
for back in ['https://evil.com', '//evil.com', '/\\\\evil.com', '/admin@evil.com', 'javascript:alert(1)']:
    t = tok('/admin/inscriptions')
    r = c.post('/admin/inscriptions/TCC-2026-TEST/statut', data={'statut': 'confirme', 'back': back, 'csrf_token': t})
    assert 'evil' not in r.headers['Location'] and 'javascript' not in r.headers['Location'], (back, r.headers['Location'])
# recherche : % littéral
assert c.get('/admin/inscriptions?q=%25').status_code == 200
print('ok')''')
    return rc == 0, out


@test
def admin_prefix():
    rc, out = run(PRELUDE.replace("login(prefix='admin'", "login(prefix='portal'") + '''
assert c.get('/admin/login').status_code == 404 and c.get('/admin').status_code == 404
assert c.get('/portal/login').status_code == 200
r = login(prefix='portal'); assert r.status_code == 302 and r.headers['Location'].endswith('/portal')
page = c.get('/portal').get_data(True)
assert 'href="/portal/inscriptions"' in page and '/admin/' not in page
assert c.get('/portal/reglages').status_code == 200
print('ok')''', ADMIN_PREFIX='portal')
    return rc == 0, out


@test
def production_rules():
    ok, out = True, ''
    rc, o = run('import app', APP_ENV='production', DATABASE_URL='postgresql://u:p@localhost/db')
    ok &= rc != 0 and 'SECRET_KEY' in o; out += o[-200:]
    rc, o = run('import app', APP_ENV='production', SECRET_KEY='x' * 40, DATABASE_URL='')
    ok &= rc != 0 and 'DATABASE_URL' in o
    rc, o = run('import app', APP_ENV='production', SECRET_KEY='x' * 40, ALLOW_SQLITE_IN_PRODUCTION='1', UPLOADS_DIR='')
    ok &= rc != 0 and 'médias' in o
    rc, o = run('import app', ADMIN_PREFIX='contact')
    ok &= rc != 0 and 'ADMIN_PREFIX' in o
    rc, o = run('''
from app import app, database_uri
import os
for u in ['postgres://a:b@h/d', 'postgresql://a:b@h/d']:
    os.environ['DATABASE_URL'] = u; assert database_uri() == 'postgresql+psycopg://a:b@h/d'
c = app.test_client()
r = c.get('/', base_url='https://exemple.com', headers={'X-Forwarded-Proto': 'https'})
h = r.headers
assert 'max-age=31536000' in h['Strict-Transport-Security'] and 'upgrade-insecure-requests' in h['Content-Security-Policy']
assert '__Host-tcc_sid' in app.config['SESSION_COOKIE_NAME'] and app.config['SESSION_COOKIE_SECURE']
print('ok')''', APP_ENV='production', SECRET_KEY='x' * 40, ALLOW_SQLITE_IN_PRODUCTION='1', UPLOADS_DIR='/tmp/up-prod-test')
    ok &= rc == 0
    out += o[-300:] if rc else ''
    return ok, out


if __name__ == '__main__':
    failed = 0
    for name, fn in TESTS.items():
        ok, out = fn()
        print(('PASS ' if ok else 'FAIL ') + name)
        if not ok:
            failed += 1
            print(out[-1500:])
    sys.exit(1 if failed else 0)
