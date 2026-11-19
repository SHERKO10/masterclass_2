# Audit de sécurité et durcissement : Masterclass IPNET

Périmètre : backend, sécurité, déploiement. **Aucun fichier du frontend n'a été modifié** (templates existants, CSS, JS, textes, routes publiques). Les 8 pages publiques produisent exactement la même réponse (mêmes tailles en octets) avant et après.

Toutes les sections modifiées sont repérées dans le code par `SECURITY HARDENING`.

---

## 1. Synthèse de l'audit (OWASP Top 10 et risques demandés)

| Risque | Constat sur le code d'origine | Gravité | Action |
|---|---|---|---|
| **SQL Injection** | Aucune. ORM paramétré partout ; le seul `text()` utilise des noms constants. Recherche admin : les jokers `%` `_` étaient interprétés | Faible | Jokers échappés (C13) |
| **XSS** (reflected / stored / DOM) | Aucune faille. Autoescape Jinja actif ; le seul `\|safe` porte sur un `&nbsp;` littéral ; pas de script inline ; `innerHTML` uniquement sur du HTML serveur de même origine. Contact, messages, intervenants, partenaires, programme, pass, réglages, galerie testés (XSS stocké injecté dans le formulaire Contact : rendu échappé côté admin) | n/a | Aucun changement nécessaire. CSP stricte conservée |
| **CSRF** | Protégé (Flask-WTF sur tous les formulaires) | n/a | Vérifié par test |
| **Session fixation** | Session régénérée à la connexion | n/a | Conservé, renforcé (C5) |
| **Session hijacking** | Cookie signé non révocable côté serveur, pas de durée maximale, non invalidé au changement de mot de passe | Moyenne | C5 |
| **Clickjacking** | `X-Frame-Options: DENY` + `frame-ancestors 'none'` | n/a | Conservé |
| **Open redirect** | `safe_back` acceptait `/adminXXX` et des variantes avec contrôles/antislash | Faible | C12 |
| **Path traversal / LFI** | `send_from_directory` protégeait déjà ; aucune liste blanche | Faible | Liste blanche stricte (C8) |
| **RFI / SSRF** | Aucune requête sortante vers une URL fournie par un utilisateur | n/a | Aucune surface |
| **IDOR / Broken Access Control** | Ticket protégé par jeton ; entités admin en liste blanche ; tout l'admin derrière `admin_required` | n/a | Conservé ; `admin_required` revalide l'utilisateur (C5) |
| **Broken Authentication** | Argon2, anti-énumération, limite par IP. Pas de limite par compte, pas de MFA | Moyenne | C6, C7 |
| **Security Misconfiguration** | `COOKIE_SECURE=0` et `BEHIND_PROXY=0` par défaut : un oubli en production = cookies sans `Secure`, mauvaise IP pour la limitation. SECRET_KEY auto-générée sur disque éphémère. SQLite acceptée silencieusement en production | **Élevée** | C1, C2, C3 |
| **Uploads** | Images : bonne base (décodage + ré-encodage). Vidéos : seul `ftyp` vérifié, fichier recopié tel quel (polyglotte possible) | Moyenne | C9, C10 |
| **DoS** | Tout formulaire public acceptait jusqu'à 160 Mo | Moyenne | C11 |
| **Journalisation / monitoring** | Aucune trace des connexions ni des actions admin | Moyenne | C14 |
| **Persistance** | Médias perdus à chaque déploiement Railway | **Élevée** (disponibilité) | C4 |

Points résiduels signalés, **non modifiés** car relevant du comportement métier :

- `/verifier/<ref>` est public et affiche prénom + initiale. Les références (`TCC-2026-XXXX`, 31⁴ combinaisons) sont énumérables lentement ; limité à 30/min et 300/h par IP (C15). Allonger la référence changerait le ticket visible.
- Le contrôle de capacité (`places_taken`) n'est pas atomique : deux inscriptions simultanées sur la dernière place peuvent la dépasser. Impact métier faible à 60 places.
- Le jeton du ticket est dans l'URL (`?k=`) : visible dans les journaux HTTP de l'hébergeur.

---

## 2. Modifications (problème, risque, avant, après)

### C1 · SECRET_KEY obligatoire en production
**Problème.** Clé auto-générée dans `instance/secret.key`, y compris en production.
**Risque.** Sur Railway le disque est éphémère : à chaque déploiement toutes les sessions et jetons CSRF tombent ; avec plusieurs workers/réplicas, chacun peut avoir une clé différente. Gravité : élevée.
```python
# AVANT
def load_secret():
    key = os.environ.get('SECRET_KEY')
    if key:
        return key
    f = INSTANCE / 'secret.key'
    if not f.exists():
        f.write_text(secrets.token_hex(32))
    return f.read_text().strip()
```
```python
# APRÈS  (### SECURITY HARDENING)
def load_secret():
    key = os.environ.get('SECRET_KEY')
    if key:
        if IS_PROD and len(key) < 32:
            raise RuntimeError('SECRET_KEY trop courte : 32 caractères minimum en production.')
        return key
    if IS_PROD:
        raise RuntimeError('SECRET_KEY est obligatoire en production. ...')
    f = INSTANCE / 'secret.key'          # développement local : comportement historique
    ...
```
Le mode production est détecté automatiquement sur Railway (`RAILWAY_*`), ou forcé par `APP_ENV=production`. Local : inchangé.

### C2 · Base de données : SQLite en local, PostgreSQL en production
**Problème.** URL `postgres://` (Railway/Heroku) non reconnue par SQLAlchemy 2 ; SQLite acceptée silencieusement en production (données perdues au redéploiement) ; pas de reconnexion automatique ; les erreurs SQL pouvaient écrire des paramètres (e-mails, téléphones) dans les journaux.
**Risque.** Perte de données, fuite de données personnelles dans les logs. Gravité : élevée.
```python
# AVANT
SQLALCHEMY_DATABASE_URI=os.environ.get('DATABASE_URL', 'sqlite:///app.db'),
```
```python
# APRÈS
def database_uri():
    url = os.environ.get('DATABASE_URL', '').strip()
    if not url:
        if IS_PROD and os.environ.get('ALLOW_SQLITE_IN_PRODUCTION') != '1':
            raise RuntimeError('DATABASE_URL est obligatoire en production ...')
        return 'sqlite:///app.db'
    if url.startswith('postgres://'):
        url = 'postgresql://' + url[len('postgres://'):]
    if url.startswith('postgresql://'):
        url = 'postgresql+psycopg://' + url[len('postgresql://'):]
    return url
...
SQLALCHEMY_ENGINE_OPTIONS={'pool_pre_ping': True, 'pool_recycle': 280, 'hide_parameters': True},
```
`ensure_columns()` est généralisée (SQLite et PostgreSQL) pour ajouter les colonnes MFA sur une base existante. Testé sur PostgreSQL 16 réel et sur une ancienne base SQLite.

### C3 · HTTPS, cookies, HSTS, reverse proxy Railway
**Problème.** `COOKIE_SECURE` et `BEHIND_PROXY` valaient 0 par défaut ; `ProxyFix` avec `x_host=1` faisait confiance à un `X-Forwarded-Host` potentiellement forgé.
**Risque.** Cookie de session transmissible en clair, limitation de débit appliquée à l'IP du proxy (donc à tout le monde), faux nom d'hôte dans le QR code des tickets. Gravité : moyenne à élevée.
```python
# AVANT
SESSION_COOKIE_NAME='tcc_sid',
SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE') == '1',
if os.environ.get('BEHIND_PROXY') == '1':
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
```
```python
# APRÈS
COOKIE_SECURE = env_flag('COOKIE_SECURE', IS_PROD)      # 1 par défaut en production
BEHIND_PROXY = env_flag('BEHIND_PROXY', IS_PROD)
SESSION_COOKIE_NAME='__Host-tcc_sid' if COOKIE_SECURE else 'tcc_sid',
if BEHIND_PROXY:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=int(os.environ.get('PROXY_HOPS', '1')), x_proto=1,
                            x_host=1 if env_flag('PROXY_TRUST_HOST', False) else 0)
if _hosts:   # ALLOWED_HOSTS (optionnel)
    app.config['TRUSTED_HOSTS'] = _hosts + ['healthcheck.railway.app']
```
Le préfixe `__Host-` oblige le navigateur à refuser le cookie s'il n'est pas `Secure`, sans `Domain`, à la racine. HSTS (`max-age=31536000; includeSubDomains`) est envoyé dès que `COOKIE_SECURE` est actif ; `preload` reste optionnel (`HSTS_PRELOAD=1`) car irréversible.

### C4 · Persistance des médias (couche d'abstraction)
**Problème.** Les médias étaient écrits dans `instance/uploads`, sur disque éphémère.
**Risque.** Perte de toutes les photos, logos et vidéos à chaque déploiement. Gravité : élevée.
```python
# AVANT
im.save(UPLOADS / name, 'WEBP', quality=88)
...
return send_from_directory(UPLOADS, filename, max_age=3600)
```
```python
# APRÈS : nouveau module storage.py (LocalStorage / S3Storage), même nom de fichier en base
storage.save(name, out.getvalue(), 'image/webp')
...
return storage.serve(filename)
```
Backend choisi par l'environnement : `local` (défaut, volume Railway détecté automatiquement) ou `s3` (AWS S3, Backblaze B2, Cloudflare R2, MinIO). Bucket privé : l'application relit et sert les fichiers (URL `/media/...` inchangées, **CSP inchangée**, requêtes `Range` des vidéos, `ETag`/304). En production, démarrage refusé si les médias seraient perdus (`ALLOW_EPHEMERAL_UPLOADS=1` pour passer outre). Commande `flask migrate-media` pour copier l'existant. Testé avec un faux S3 (upload, lecture, 206, 304, 404, suppression au remplacement).

### C5 · Sessions administrateur
**Problème.** Cookie signé : la déconnexion et le changement de mot de passe n'invalidaient pas un cookie volé ; aucune durée maximale (un cookie rejoué rafraîchissait indéfiniment son horodatage).
**Risque.** Détournement de session persistant. Gravité : moyenne.
```python
# AVANT
def admin_required(fn):
    @wraps(fn)
    def wrapper(*a, **k):
        if not session.get('uid') or time.time() - session.get('ts', 0) > 7200:
            session.clear()
            return redirect(url_for('admin_login'))
        session['ts'] = time.time()
        return fn(*a, **k)
```
```python
# APRÈS
def session_fp(user):   # lié au hash du mot de passe
    return hmac.new(app.config['SECRET_KEY'].encode(), user.password_hash.encode(), 'sha256').hexdigest()[:24]

def current_admin():
    ...
    if now - session.get('ts', 0) > IDLE_TIMEOUT or now - session.get('iat', 0) > ABSOLUTE_TIMEOUT:
        return None                       # inactivité 2 h (inchangé) + durée maximale 12 h
    user = db.session.get(AdminUser, uid)
    if not user or not hmac.compare_digest(session.get('sv', ''), session_fp(user)):
        return None                       # compte supprimé ou mot de passe changé : session morte
```
Limite connue : sans stockage de sessions côté serveur, la déconnexion supprime le cookie du navigateur mais ne révoque pas une copie volée avant son expiration (2 h d'inactivité, 12 h maximum). Changer le mot de passe (`create-admin`) révoque immédiatement toutes les sessions.

### C6 · Brute force
**Problème.** Limite par adresse IP uniquement.
**Risque.** Attaque distribuée (plusieurs IP) sur un même compte. Gravité : moyenne.
```python
# AVANT
@limiter.limit('8 per minute;40 per hour', methods=['POST'])
```
```python
# APRÈS : en plus, 10 essais / 15 min par compte ciblé
@limiter.limit('8 per minute;40 per hour', methods=['POST'])
@limiter.limit('10 per 15 minutes', key_func=_login_key, scope='login-account', methods=['POST'])
```
Compromis : un attaquant peut verrouiller temporairement la connexion d'un compte connu (15 min). C'est le prix de la protection ; le MFA (C7) et un préfixe d'administration discret réduisent l'intérêt.

### C7 · MFA / TOTP optionnel
**Problème.** Mot de passe seul.
**Risque.** Mot de passe réutilisé, hameçonné ou deviné = compromission totale de l'administration. Gravité : moyenne.
**Après.** Nouveau module `mfa.py`, routes `/<prefixe>/mfa` et `/<prefixe>/securite`, deux nouvelles templates (les templates existants ne sont pas modifiés). Compatible Google Authenticator, Microsoft Authenticator, Authy. Secret chiffré en base (Fernet), anti-rejeu du code, tolérance ±30 s, limitation 6 essais / 5 min par compte, session intermédiaire de 5 min. Désactivation : mot de passe + code. Secours : `flask --app app disable-mfa <identifiant>`. Sans activation, la connexion est strictement celle d'avant. Colonnes ajoutées au modèle `AdminUser` : `totp_secret`, `totp_last_step` (nullables).
Aucun lien n'a été ajouté dans le menu d'administration pour ne pas toucher aux templates existants : la page s'ouvre par son URL `/<prefixe>/securite`.

### C8 · Préfixe d'administration (`ADMIN_PREFIX`)
**Problème.** `/admin` prévisible, ciblé par tous les scanners.
**Risque.** Bruit, tentatives automatisées. Gravité : faible (ce n'est **pas** un contrôle d'accès : l'authentification reste la vraie protection).
```python
# AVANT
@app.route('/admin/login', methods=['GET', 'POST'])
...
@app.get('/admin')
```
```python
# APRÈS
ADMIN = '/' + ADMIN_PREFIX              # ADMIN_PREFIX=portal -> /portal ; vide -> /admin
@app.route(f'{ADMIN}/login', methods=['GET', 'POST'])
...
@app.get(f'{ADMIN}')
```
Les noms d'endpoints sont conservés (`admin_login`, `admin_list`...) : tous les `url_for(...)` des templates, le menu et les redirections suivent sans modification. Avec un préfixe, `/admin` répond 404. Valeurs réservées refusées (`media`, `contact`...). Les cookies, en-têtes `no-store`, `X-Robots-Tag` et la redirection `back` suivent le préfixe.

### C9 · Uploads : images
**Problème.** Extension non vérifiée, bombes de décompression seulement en avertissement, décodage JPEG pleine taille.
**Risque.** Fichier inattendu, saturation mémoire du conteneur. Gravité : faible.
```python
# AVANT
data = file.stream.read(5 * 1024 * 1024 + 1)
...
im = im.convert(...); im.thumbnail((1200, 1200))
im.save(UPLOADS / name, 'WEBP', quality=88)
```
```python
# APRÈS
if not _ext_ok(file, IMAGE_EXT): raise ValueError(...)        # .jpg .jpeg .png .webp
warnings.simplefilter('error', Image.DecompressionBombWarning) # bombe = erreur
if im.format == 'JPEG': im.draft('RGB', (2400, 2400))          # décodage réduit
...
storage.save(name, out.getvalue(), 'image/webp')
```
Le contenu réel est décodé par Pillow (le `Content-Type` envoyé par le navigateur n'est jamais utilisé), puis **ré-encodé en WebP** : seule la matrice de pixels survit, donc plus de script, de données collées après l'image (polyglotte) ni de métadonnées. Testé : `<?php>` et `<script>` déguisés en `.jpg`/`.png` refusés ; PNG + script collé accepté mais le script disparaît ; `.svg` et `.html` refusés. Messages d'erreur identiques à ceux d'avant.

### C10 · Uploads : vidéos
**Problème.** Seuls 4 octets (`ftyp`) étaient contrôlés, puis le fichier était recopié tel quel.
**Risque.** Un fichier HTML/script ou une archive pouvait être précédé ou suivi d'un en-tête MP4 forgé (polyglotte) et servi depuis le domaine du site. Gravité : moyenne.
```python
# AVANT
head = file.stream.read(12)
if head[4:8] != b'ftyp':
    raise ValueError('La vidéo doit être au format MP4.')
```
```python
# APRÈS
if not _ext_ok(file, {'.mp4'}): raise ValueError('La vidéo doit être au format MP4.')
if size > MAX_VIDEO: raise ValueError('Vidéo trop lourde (150 Mo maximum).')
if size < 16 or not _mp4_valid(f, size): raise ValueError('La vidéo doit être au format MP4.')
```
`_mp4_valid` parcourt les boîtes de plus haut niveau : `ftyp` en premier, `moov` présent, boîtes bien formées qui se suivent **exactement jusqu'au dernier octet**. Rien ne peut être ajouté avant ni après. Testé : HTML renommé `.mp4`, MP4 + script collé, `ftyp` seul, mauvaise extension : tous refusés. Défense en profondeur : `nosniff`, type servi fixé par l'extension (`video/mp4`), CSP.

### C11 · Taille des requêtes publiques
**Problème.** `MAX_CONTENT_LENGTH` de 160 Mo s'appliquait aussi à `/contact` et `/inscription`.
**Risque.** Saturation mémoire/disque par de gros envois anonymes. Gravité : moyenne.
```python
# APRÈS : enregistré AVANT CSRFProtect (qui lit le corps)
@app.before_request
def limit_public_body():
    if not (request.path == ADMIN or request.path.startswith(ADMIN + '/')):
        request.max_content_length = 64 * 1024
```
Un premier essai avait placé ce hook après `CSRFProtect` : le test l'a détecté (le formulaire était déjà lu). L'ordre d'enregistrement est désormais commenté dans le code.

### C12 · Redirection ouverte (`safe_back`)
```python
# AVANT
return back if back.startswith('/admin') and not back.startswith('//') else default
```
```python
# APRÈS
u = urlsplit(back)
if u.scheme or u.netloc or not (u.path == ADMIN or u.path.startswith(ADMIN + '/')): return default
# + rejet de l'antislash, des caractères de contrôle et de '//'
```
Testé : `https://evil.com`, `//evil.com`, `/\evil.com`, `/admin@evil.com`, `javascript:` : tous neutralisés.

### C13 · Recherche admin et comparaison de jeton
```python
# AVANT                                        # APRÈS
like = f'%{t}%'                                like = f'%{esc_like(t)}%'  ;  c.ilike(like, escape='\\')
secrets.compare_digest(k, r.token)             hmac.compare_digest(k.encode(), r.token.encode())
```
Le second corrige un **bug réel** : `/ticket/<ref>?k=é` (caractère non-ASCII) provoquait une erreur 500 (`TypeError`) ; c'est maintenant un 404. Vérifié par test.

### C14 · Journalisation de sécurité
Nouveau logger `security` (sortie standard, lisible dans les logs Railway). Événements : connexions réussies/échouées, MFA, expirations, limitations de débit, rejets CSRF, uploads refusés, et toutes les actions d'écriture de l'administration. Aucune donnée sensible (mot de passe, code MFA, cookie, jeton) ; l'identifiant saisi est réduit à une empreinte. Une page 500 neutre est ajoutée (gabarit `error.html` existant) ; les paramètres SQL sont masqués dans les erreurs.

### C15 · En-têtes HTTP
```python
# AVANT
'Permissions-Policy': 'camera=(), microphone=(), geolocation=()'
(CSP sans connect-src ; no-store sur /admin et /ticket)
```
```python
# APRÈS
CSP d'origine conservée telle quelle (polices Google, images, vidéos locales) + connect-src 'self'
+ upgrade-insecure-requests (HTTPS seulement)
Permissions-Policy étendue : payment, usb, accelerometer, gyroscope, magnetometer, interest-cohort
Cross-Origin-Opener-Policy: same-origin ; Cross-Origin-Resource-Policy: same-site
X-Permitted-Cross-Domain-Policies: none ; X-Robots-Tag: noindex sur l'admin
no-store étendu à /verifier ; HSTS (+ preload optionnel)
```
Aucune de ces valeurs ne touche les polices, images ou vidéos du site (les pages se chargent à l'identique).

### C16 · Limiteur de débit (Redis)
```python
# AVANT
limiter = Limiter(get_remote_address, app=app, default_limits=['400 per hour'], storage_uri='memory://')
```
```python
# APRÈS
REDIS_URL = os.environ.get('REDIS_URL', '').strip()
limiter = Limiter(get_remote_address, app=app, default_limits=['400 per hour'],
                  storage_uri=REDIS_URL or 'memory://',
                  storage_options={'socket_connect_timeout': 2, 'socket_timeout': 2} if REDIS_URL else {},
                  in_memory_fallback_enabled=bool(REDIS_URL))
```
Sans `REDIS_URL` : mémoire (local). Avec : Redis partagé entre workers. Redis en panne : le site reste en ligne (repli mémoire). Testé sur un vrai Redis.

### C17 · Sonde de santé
Route `GET /healthz` (réponse `ok`, ping base de données, aucune donnée exposée, hors limitation) pour le healthcheck Railway.

---

## 3. Fichiers

**Modifiés**
- `app.py` : configuration, sécurité, authentification, MFA, uploads, stockage, en-têtes, journaux, CLI
- `models.py` : 2 colonnes nullables sur `AdminUser` (MFA)
- `requirements.txt` : psycopg, redis, boto3, pyotp, cryptography ; bornes de version
- `.env.example` : toutes les variables
- `README.md` : renvoi vers DEPLOYMENT.md

**Créés**
- `storage.py` : abstraction du stockage (local / S3)
- `mfa.py` : TOTP chiffré, anti-rejeu
- `templates/admin/mfa.html`, `templates/admin/security.html` : nouvelles pages d'administration (aucun template existant modifié)
- `Procfile`, `.python-version`, `runtime.txt`, `.gitignore`
- `DEPLOYMENT.md`, `SECURITY_AUDIT.md`
- `tests/smoke_test.py`

**Non modifiés** : `templates/` existants, `static/` (CSS, JS, images), `content.py`.

---

## 4. Checklist Railway

- [ ] Dépôt GitHub **privé**, `git status` sans `.env` ni `instance/`
- [ ] Projet Railway relié au dépôt
- [ ] Service **PostgreSQL** ajouté ; `DATABASE_URL=${{Postgres.DATABASE_URL}}` sur le service web
- [ ] Service **Redis** ajouté ; `REDIS_URL=${{Redis.REDIS_URL}}`
- [ ] `SECRET_KEY` générée (≥ 32 caractères) et stockée en variable Railway
- [ ] `MFA_ENCRYPTION_KEY` définie (si MFA envisagé)
- [ ] Bucket S3/B2/R2 créé (privé), clé limitée à ce bucket ; variables `S3_*` renseignées (ou volume Railway monté)
- [ ] `ADMIN_PREFIX` choisi (optionnel)
- [ ] `ALLOWED_HOSTS` renseigné avec le domaine final (optionnel, recommandé)
- [ ] Domaine public généré / domaine personnalisé configuré (HTTPS automatique)
- [ ] Healthcheck path : `/healthz`
- [ ] Déploiement réussi (logs sans `RuntimeError`)
- [ ] Administrateur créé (`railway ssh` puis `flask --app app create-admin ...`)
- [ ] MFA activé sur chaque compte admin (`/<prefixe>/securite`)
- [ ] Test : envoi d'une image, redéploiement, l'image est toujours là
- [ ] Test : inscription complète, ticket, vérification QR
- [ ] Sauvegarde Postgres programmée **et restauration testée**
- [ ] Copie des médias vers un second emplacement

## 5. Checklist sécurité

- [x] Mots de passe Argon2, anti-énumération, délai sur échec
- [x] Limitation de débit partagée (Redis) : connexion (IP + compte), MFA, inscription, contact, vérification
- [x] CSRF sur tous les formulaires
- [x] Sessions : HttpOnly, SameSite=Lax, Secure + `__Host-`, inactivité 2 h, durée max 12 h, révocation au changement de mot de passe
- [x] MFA TOTP optionnel, chiffré, anti-rejeu
- [x] Requêtes SQL paramétrées uniquement
- [x] XSS : autoescape, aucun script inline, CSP stricte
- [x] Uploads : extension + contenu réel + taille ; images ré-encodées ; MP4 validé structurellement
- [x] Liste blanche stricte des chemins `/media`
- [x] Corps des requêtes publiques plafonné à 64 Ko
- [x] HSTS, CSP, nosniff, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP, CORP
- [x] ProxyFix configuré pour 1 proxy, `X-Forwarded-Host` non approuvé, `ALLOWED_HOSTS` optionnel
- [x] SECRET_KEY obligatoire, DATABASE_URL obligatoire, médias durables obligatoires en production
- [x] Journaux de sécurité sans donnée sensible
- [x] Aucun secret dans le dépôt (`.gitignore`)
- [ ] **À votre charge** : mots de passe admin longs et uniques, MFA activé, accès Railway/GitHub avec 2FA, rotation des clés S3, sauvegardes testées, mises à jour de dépendances (`pip list --outdated`)
- [ ] Optionnel : WAF/CDN (Cloudflare) devant le domaine, `HSTS_PRELOAD`, verrouillage des versions (`pip freeze`)

---

## 6. Scores

> Évaluation indicative de l'auteur de cette revue, pas une certification. Elle repose sur le code, les tests ci-dessous et le modèle de menace d'un site public avec un petit nombre d'administrateurs.

**Score actuel (code d'origine déployé tel quel sur Railway) : 6,5 / 10**
Bonnes bases : Argon2, CSRF, ORM, CSP stricte, ré-encodage des images, anti-énumération. Pénalisé par : médias perdus au redéploiement, clé secrète éphémère, cookies non `Secure` si une variable est oubliée, limiteur en mémoire par worker, vidéo non validée, aucun MFA, aucun journal, gros POST publics.

**Score après corrections : 9 / 10**
Non atteint à 10 : sessions par cookie signé non révocables individuellement, MFA optionnel (non imposé), énumération lente de `/verifier`, pas de WAF, dépendances non verrouillées au hash, et dépendance à la bonne configuration de Railway.

## 7. Comment cela a été vérifié

- `tests/smoke_test.py` : 8 scénarios, tous réussis.
- Pages publiques : mêmes codes HTTP et mêmes tailles de réponse qu'avant modification (14 061 / 6 912 / 10 070 / 3 781 / 6 105 / 7 585 / 10 154 octets).
- PostgreSQL 16 réel : création des tables, seed, inscription, pages d'administration, recherche, export CSV.
- Redis réel : le limiteur utilise `RedisStorage`.
- Ancienne base SQLite d'origine : l'application démarre et ajoute les colonnes MFA.
- Stockage S3 (service simulé) : upload, lecture, requêtes `Range`, `ETag`, suppression.
- Démarrage via le `Procfile` sous gunicorn en mode production : `/healthz`, HSTS, CSP.

Non testé ici : un vrai compte Railway, un vrai bucket AWS/B2/R2, un vrai nom de domaine HTTPS. Ces éléments dépendent de votre environnement ; la checklist ci-dessus sert à les valider au premier déploiement.
