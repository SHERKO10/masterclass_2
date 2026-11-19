# Déploiement : Masterclass IPNET

Le frontend, les templates et les routes publiques sont inchangés. Tout ce qui suit concerne le backend, la sécurité et l'hébergement.

Principe : **le même code tourne partout**. Le comportement change uniquement selon les variables d'environnement.

| | Local (`python app.py`) | Production (Railway) |
|---|---|---|
| Mode | `development` (détecté) | `production` (détecté via les variables Railway) |
| Base | SQLite `instance/app.db` | PostgreSQL via `DATABASE_URL` |
| Limiteur | mémoire | Redis via `REDIS_URL` |
| Médias | `instance/uploads` | bucket S3 (ou volume Railway) |
| Clé secrète | auto-générée (`instance/secret.key`) | `SECRET_KEY` **obligatoire** |
| Cookies / HSTS | HTTP simple | `Secure`, `__Host-`, HSTS, ProxyFix |

---

## 1. Installation locale

```bash
python3 -m venv .venv
source .venv/bin/activate            # Windows : .venv\Scripts\activate
pip install -r requirements.txt
flask --app app create-admin votre_identifiant     # mot de passe : 12 caractères minimum
python app.py                                      # http://127.0.0.1:5000
```

Aucune variable n'est nécessaire. La base et le contenu initial sont créés au premier lancement.

### Tester avant de déployer

```bash
python tests/smoke_test.py
```

La suite vérifie : pages publiques, connexion et anti-énumération, brute force, CSRF, expiration de session, MFA (y compris rejeu), uploads malveillants (script déguisé, polyglotte, mauvaise extension, MP4 falsifié), traversée de répertoire sur `/media`, XSS stocké, redirection ouverte, préfixe d'administration, règles de production. Chaque scénario utilise sa propre base temporaire : `instance/` n'est pas touché.

### Tester le mode production en local

```bash
# macOS / Linux
APP_ENV=production SECRET_KEY=$(python -c "import secrets;print(secrets.token_hex(32))") \
DATABASE_URL=sqlite:///app.db ALLOW_SQLITE_IN_PRODUCTION=1 ALLOW_EPHEMERAL_UPLOADS=1 python app.py
```

Sous Windows (PowerShell) :

```powershell
$env:APP_ENV="production"; $env:SECRET_KEY=(python -c "import secrets;print(secrets.token_hex(32))")
$env:DATABASE_URL="sqlite:///app.db"; $env:ALLOW_SQLITE_IN_PRODUCTION="1"; $env:ALLOW_EPHEMERAL_UPLOADS="1"
python app.py
```

En mode production, le cookie de session est `Secure` : sur `http://127.0.0.1` le navigateur ne le renverra pas et la connexion admin ne fonctionnera pas. C'est normal. Ce test sert à vérifier que l'application démarre et applique les garde-fous.

## 2. PostgreSQL en local (optionnel)

```bash
docker run -d --name mc-pg -e POSTGRES_USER=mc -e POSTGRES_PASSWORD=mcpass -e POSTGRES_DB=masterclass -p 5432:5432 postgres:16
export DATABASE_URL=postgresql://mc:mcpass@localhost:5432/masterclass
python app.py
```

Les formes `postgres://` et `postgresql://` sont converties automatiquement pour le pilote `psycopg`. Les tables sont créées au démarrage et les colonnes ajoutées par cette version (MFA) sont migrées automatiquement, y compris sur une base existante.

Pour repartir de vos données SQLite actuelles, voir la section 8.

---

## 3. Railway : déploiement pas à pas

### 3.1 Dépôt GitHub privé

```bash
git init && git add . && git commit -m "Masterclass IPNET"
git branch -M main
git remote add origin git@github.com:VOTRE_COMPTE/masterclass-ipnet.git
git push -u origin main
```

`.gitignore` exclut `.env`, `instance/*`, les bases et les sauvegardes. Vérifiez avec `git status` qu'aucun secret n'est ajouté.

### 3.2 Projet et services

1. Railway → **New Project** → **Deploy from GitHub repo** → choisir le dépôt privé.
2. Dans le même projet : **New** → **Database** → **PostgreSQL**.
3. **New** → **Database** → **Redis**.
4. (Médias) créer un bucket S3-compatible, voir section 4.

### 3.3 Variables du service web

Dans le service de l'application → **Variables**. Les références `${{...}}` utilisent le nom exact de vos services (ici `Postgres` et `Redis`).

| Variable | Valeur |
|---|---|
| `SECRET_KEY` | `python -c "import secrets;print(secrets.token_hex(32))"` (obligatoire) |
| `DATABASE_URL` | `${{Postgres.DATABASE_URL}}` |
| `REDIS_URL` | `${{Redis.REDIS_URL}}` |
| `ADMIN_PREFIX` | par exemple `portal` (optionnel) |
| `S3_BUCKET`, `S3_ENDPOINT_URL`, `S3_REGION`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY` | voir section 4 |
| `ALLOWED_HOSTS` | `monsite.com,www.monsite.com,.up.railway.app` (optionnel mais recommandé) |
| `MFA_ENCRYPTION_KEY` | une seconde clé aléatoire (recommandé si vous activez le MFA) |

Rien d'autre n'est requis : `APP_ENV`, `COOKIE_SECURE` et `BEHIND_PROXY` se règlent seuls sur Railway.

> Si une variable de référence ne se résout pas, vérifiez dans l'onglet Variables du service Postgres / Redis le nom exact de la variable (`DATABASE_URL`, `REDIS_URL`).

### 3.4 Démarrage

Le `Procfile` lance :

```
gunicorn --preload -w ${WEB_CONCURRENCY:-2} --threads 4 --timeout 300 -b 0.0.0.0:${PORT:-8000} app:app
```

- `--preload` : les tables sont créées une seule fois, avant la création des workers.
- `--timeout 300` : laisse le temps d'envoyer une vidéo de 150 Mo.
- Python 3.12 est fixé par `.python-version` (et `runtime.txt`).

Dans **Settings → Networking**, générez un domaine public (ou ajoutez votre domaine personnalisé). Dans **Settings → Deploy**, vous pouvez définir le **Healthcheck Path** sur `/healthz`.

> Si vous activez `ALLOWED_HOSTS`, le nom `healthcheck.railway.app` est ajouté automatiquement pour la sonde de santé.

### 3.5 Créer l'administrateur

Le mot de passe est demandé de façon interactive, il ne passe jamais dans une variable d'environnement.

**Méthode A : dans le conteneur** (recommandée)

```bash
npm i -g @railway/cli && railway login && railway link
railway ssh
# puis, dans le conteneur :
flask --app app create-admin votre_identifiant
```

**Méthode B : depuis votre poste**, avec l'URL **publique** de PostgreSQL (la variable `DATABASE_PUBLIC_URL` du service Postgres ; l'URL interne `*.railway.internal` n'est pas joignable depuis chez vous) :

```bash
DATABASE_URL="<DATABASE_PUBLIC_URL>" SECRET_KEY="<la même que sur Railway>" APP_ENV=production \
  ALLOW_EPHEMERAL_UPLOADS=1 flask --app app create-admin votre_identifiant
```

Relancer `create-admin` sur un identifiant existant **change son mot de passe** et **déconnecte toutes ses sessions**.

### 3.6 Vérifications après déploiement

- `https://votre-domaine/` s'affiche normalement.
- `https://votre-domaine/healthz` répond `ok`.
- `https://votre-domaine/admin` répond 404 si `ADMIN_PREFIX` est défini ; `https://votre-domaine/portal/login` s'affiche.
- Test des en-têtes : `curl -sI https://votre-domaine/ | grep -i -E "strict|content-security|cross-origin"`.
- Envoyez une image dans l'administration, déclenchez un redéploiement, vérifiez que l'image est toujours là.

---

## 4. Stockage des médias (persistance)

Le disque d'un conteneur Railway est **effacé à chaque déploiement**. En production, l'application refuse de démarrer si les médias ne sont pas stockés durablement, sauf `ALLOW_EPHEMERAL_UPLOADS=1`.

### Option A : bucket S3-compatible (recommandé)

Le bucket peut rester **privé** : l'application relit les fichiers et les sert elle-même sur `/media/...` (les URL du site ne changent pas, la CSP non plus, les lectures partielles de vidéo fonctionnent).

| Fournisseur | `S3_ENDPOINT_URL` | `S3_REGION` |
|---|---|---|
| AWS S3 | (vide) | ex. `eu-west-3` |
| Backblaze B2 | `https://s3.<région>.backblazeb2.com` | ex. `us-west-004` |
| Cloudflare R2 | `https://<compte>.r2.cloudflarestorage.com` | `auto` |

Créez une clé d'accès limitée à ce seul bucket (lecture, écriture, suppression d'objets).

### Option B : volume Railway

Ajoutez un **Volume** au service web, monté par exemple sur `/data`. Railway renseigne `RAILWAY_VOLUME_MOUNT_PATH` et l'application stocke alors les médias dans `<volume>/uploads` automatiquement. Simple, mais lié à un seul service, sans réplication, et à sauvegarder séparément (section 7).

### Migrer des médias existants

```bash
# avec STORAGE_BACKEND / S3_* définis dans l'environnement
flask --app app migrate-media --source instance/uploads
```

Les noms de fichiers ne changent pas : la base n'a pas à être modifiée.

---

## 5. Redis

Ajoutez le service Redis et définissez `REDIS_URL=${{Redis.REDIS_URL}}` sur le service web. Les compteurs de limitation (connexion, MFA, inscription, contact...) sont alors partagés entre tous les workers et survivent aux redéploiements.

Si Redis devient indisponible, l'application reste en ligne et bascule temporairement sur un compteur mémoire (un avertissement est journalisé). Sans `REDIS_URL` en production, un avertissement est journalisé au démarrage.

---

## 6. Authentification multifacteur (optionnelle)

1. Connectez-vous à l'administration.
2. Ouvrez `https://votre-domaine/<prefixe>/securite` (par exemple `/admin/securite`).
3. Scannez le QR code avec Google Authenticator, Microsoft Authenticator ou Authy, saisissez le code à 6 chiffres, validez.

Ensuite, la connexion demande le mot de passe **puis** le code. Pour désactiver : même page (mot de passe + code actuel).

- Le MFA est **par compte** et totalement optionnel : sans activation, rien ne change.
- Le secret TOTP est chiffré en base. Un code déjà utilisé est refusé (anti-rejeu).
- **Téléphone perdu** : un accès au serveur est nécessaire. Dans `railway ssh` : `flask --app app disable-mfa votre_identifiant`.
- Si vous changez `SECRET_KEY` sans avoir défini `MFA_ENCRYPTION_KEY`, les secrets MFA deviennent illisibles : utilisez `disable-mfa`. D'où l'intérêt de définir `MFA_ENCRYPTION_KEY` une fois pour toutes.

---

## 7. Sauvegardes et restauration

### PostgreSQL

Deux couches complémentaires :

1. **Sauvegardes Railway** : consultez l'onglet **Backups** du service Postgres, et activez-les si votre offre le permet.
2. **Export logique indépendant** (`pg_dump`), à stocker **hors de Railway** :

```bash
# URL publique de la base (variable DATABASE_PUBLIC_URL du service Postgres)
pg_dump "$DATABASE_PUBLIC_URL" --format=custom --no-owner -f "backups/masterclass-$(date +%Y%m%d-%H%M).dump"
```

Planification suggérée : quotidienne (par exemple une GitHub Action programmée, avec l'URL en secret du dépôt, qui envoie le dump vers un second bucket). Conservez 7 sauvegardes quotidiennes, 4 hebdomadaires, 6 mensuelles. Chiffrez-les (`age` ou `gpg`) : elles contiennent des noms, e-mails et téléphones.

### Médias

- Bucket S3 : activez le **versioning** et une règle de cycle de vie, et copiez régulièrement vers un second bucket d'un autre fournisseur : `rclone sync source:bucket secours:bucket`.
- Volume Railway : consultez l'onglet **Backups** du volume, et exportez périodiquement le contenu de `<volume>/uploads`.

### Restauration

```bash
# 1. Restaurer la base dans une base VIDE (idéalement d'abord une base de test)
pg_restore --clean --if-exists --no-owner -d "$DATABASE_PUBLIC_URL" backups/masterclass-AAAAMMJJ-HHMM.dump

# 2. Restaurer les médias (S3 ou dossier uploads) depuis la copie de secours

# 3. Redéployer, puis vérifier : pages publiques, connexion admin, liste des inscriptions
```

Les noms de médias sont stockés dans la base : restaurez base **et** médias de la même période.

**Testez la restauration au moins une fois avant l'événement.** Une sauvegarde jamais restaurée n'est pas une sauvegarde.

---

## 8. Reprendre les données SQLite existantes vers PostgreSQL

Pas d'outil intégré (le schéma est simple). Option propre : `pgloader`.

```bash
pgloader sqlite:///chemin/instance/app.db "$DATABASE_PUBLIC_URL"
```

Puis `flask --app app migrate-media` pour les fichiers. Si vous n'avez presque pas de données réelles, il est souvent plus simple de repartir de zéro et de saisir le contenu dans l'administration.

---

## 9. Journaux de sécurité

Écrits sur la sortie standard (visibles dans **Railway → Logs**), au format `event=... ip=... user=<empreinte>` :

`login_success`, `login_failed`, `login_password_ok_mfa_required`, `mfa_failed`, `mfa_enabled`, `mfa_disabled`, `logout`, `session_expired_or_revoked`, `rate_limited`, `csrf_rejected`, `upload_rejected`, `registration_status`, `registration_deleted`, `content_saved`, `content_deleted`, `settings_saved`, `media_updated`, `csv_export`, `server_error`.

Jamais journalisés : mots de passe, codes MFA, cookies, jetons de ticket. L'identifiant saisi est réduit à une empreinte de 10 caractères.

Point d'attention : le lien secret d'un ticket contient `?k=<jeton>`. Les journaux HTTP de la plateforme peuvent enregistrer l'URL : limitez l'accès au projet Railway aux personnes de confiance. N'activez pas `--access-logfile` de gunicorn.

---

## 10. Dépannage

| Symptôme | Cause probable |
|---|---|
| Échec au démarrage : `SECRET_KEY est obligatoire` | Variable manquante sur Railway |
| Échec : `DATABASE_URL est obligatoire` | Service Postgres non lié (`${{Postgres.DATABASE_URL}}`) |
| Échec : `les médias seraient perdus` | Aucun bucket S3 ni volume configuré (section 4) |
| Échec : `ADMIN_PREFIX invalide` | Caractères non autorisés, ou nom réservé (`media`, `contact`...) |
| Connexion admin impossible en local avec `APP_ENV=production` | Cookie `Secure` refusé en HTTP : normal |
| « Trop de requêtes » à la connexion | Limite par IP (8/min) ou par compte (10 / 15 min) : patientez |
| 400 sur toutes les pages | `ALLOWED_HOSTS` ne contient pas votre domaine |
| Redis injoignable | L'application continue (compteurs en mémoire) ; vérifier `REDIS_URL` |
