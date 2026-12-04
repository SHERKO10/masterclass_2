"""
Couche d'abstraction du stockage des médias (images / vidéos).

### SECURITY HARDENING
Le reste de l'application ne connaît que trois opérations : save / delete / serve.
Les noms stockés en base (ex. « images/ab12.webp ») ne changent pas : les templates,
le modèle de données et les URL /media/<nom> restent strictement identiques.

Backends :
  - LocalStorage : dossier local (instance/uploads par défaut, ou UPLOADS_DIR,
                   ou le volume Railway s'il est monté). Comportement historique.
  - S3Storage    : tout service compatible S3 (AWS S3, Backblaze B2, Cloudflare R2,
                   MinIO...). Le bucket peut rester PRIVÉ : les fichiers sont relus
                   et servis par l'application (aucune URL externe, la CSP reste
                   inchangée, les requêtes Range des vidéos sont gérées).
"""
import mimetypes
import os
import re
import shutil
import tempfile
from pathlib import Path

from flask import Response, abort, request, send_from_directory

# Seuls ces noms sont acceptés, en lecture comme en suppression.
# Ils correspondent exactement à ce que le code génère (uuid hexadécimal).
KEY_RE = re.compile(r'^(images|videos)/[A-Za-z0-9_-]{1,80}\.(webp|mp4)$')
CONTENT_TYPES = {'.webp': 'image/webp', '.mp4': 'video/mp4'}
CACHE_SECONDS = 3600
RANGE_RE = re.compile(r'^bytes=\d*-\d*$')


def valid_key(key):
    return bool(key) and bool(KEY_RE.fullmatch(key)) and '..' not in key


def content_type(key):
    return CONTENT_TYPES.get(Path(key).suffix.lower()) or mimetypes.guess_type(key)[0] or 'application/octet-stream'


class LocalStorage:
    name = 'local'

    def __init__(self, root):
        self.root = Path(root)
        (self.root / 'images').mkdir(parents=True, exist_ok=True)
        (self.root / 'videos').mkdir(parents=True, exist_ok=True)

    def save(self, key, src, ctype):
        """src : bytes ou objet fichier binaire. Écriture atomique."""
        if not valid_key(key):
            raise ValueError('Nom de fichier invalide.')
        dest = (self.root / key)
        fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix='.up-')
        try:
            with os.fdopen(fd, 'wb') as out:
                if isinstance(src, (bytes, bytearray)):
                    out.write(src)
                else:
                    shutil.copyfileobj(src, out, 1024 * 1024)
            os.replace(tmp, dest)
        except Exception:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    def read_into(self, key, fileobj):
        """Copie le fichier dans fileobj (export de sauvegarde)."""
        if not valid_key(key):
            raise ValueError('Nom de fichier invalide.')
        with open(self.root / key, 'rb') as f:
            shutil.copyfileobj(f, fileobj, 1024 * 1024)

    def delete(self, key):
        if not valid_key(key):
            return
        f = (self.root / key).resolve()
        if self.root.resolve() in f.parents and f.is_file():
            f.unlink()

    def serve(self, key):
        if not valid_key(key):
            abort(404)
        return send_from_directory(self.root, key, max_age=CACHE_SECONDS, mimetype=content_type(key))


class S3Storage:
    name = 's3'

    def __init__(self, bucket, endpoint_url=None, region=None, access_key=None, secret_key=None, prefix=''):
        import boto3
        from botocore.config import Config
        self.bucket = bucket
        self.prefix = prefix.strip('/') + '/' if prefix.strip('/') else ''
        cfg = Config(
            signature_version='s3v4',
            retries={'max_attempts': 3, 'mode': 'standard'},
            connect_timeout=5, read_timeout=30,
            # Backblaze B2 / R2 / MinIO refusent les checksums ajoutés par défaut par boto3 >= 1.36.
            request_checksum_calculation='when_required',
            response_checksum_validation='when_required',
        )
        self.client = boto3.client(
            's3', endpoint_url=endpoint_url or None, region_name=region or None,
            aws_access_key_id=access_key or None, aws_secret_access_key=secret_key or None, config=cfg)

    def _k(self, key):
        return self.prefix + key

    def save(self, key, src, ctype):
        if not valid_key(key):
            raise ValueError('Nom de fichier invalide.')
        import io
        body = io.BytesIO(src) if isinstance(src, (bytes, bytearray)) else src
        self.client.upload_fileobj(
            body, self.bucket, self._k(key),
            ExtraArgs={'ContentType': ctype, 'CacheControl': f'public, max-age={CACHE_SECONDS}'})

    def read_into(self, key, fileobj):
        if not valid_key(key):
            raise ValueError('Nom de fichier invalide.')
        self.client.download_fileobj(self.bucket, self._k(key), fileobj)

    def delete(self, key):
        if valid_key(key):
            self.client.delete_object(Bucket=self.bucket, Key=self._k(key))

    def serve(self, key):
        from botocore.exceptions import ClientError
        if not valid_key(key):
            abort(404)
        args = {'Bucket': self.bucket, 'Key': self._k(key)}
        rng = request.headers.get('Range', '')
        if rng and RANGE_RE.fullmatch(rng):
            args['Range'] = rng
        if request.headers.get('If-None-Match'):
            args['IfNoneMatch'] = request.headers['If-None-Match'][:200]
        try:
            obj = self.client.get_object(**args)
        except ClientError as e:
            status = e.response.get('ResponseMetadata', {}).get('HTTPStatusCode')
            code = e.response.get('Error', {}).get('Code')
            if status == 304 or code == 'NotModified':
                return Response(status=304)
            if status == 416 or code == 'InvalidRange':
                return Response(status=416)
            if status == 404 or code in ('NoSuchKey', '404'):
                abort(404)
            raise
        body = obj['Body']

        def stream():
            try:
                yield from body.iter_chunks(64 * 1024)
            finally:
                body.close()

        partial = 'ContentRange' in obj
        r = Response(stream(), status=206 if partial else 200, mimetype=content_type(key))
        r.headers['Content-Length'] = str(obj['ContentLength'])
        r.headers['Accept-Ranges'] = 'bytes'
        r.headers['Cache-Control'] = f'public, max-age={CACHE_SECONDS}'
        if partial:
            r.headers['Content-Range'] = obj['ContentRange']
        if obj.get('ETag'):
            r.headers['ETag'] = obj['ETag']
        if obj.get('LastModified'):
            r.last_modified = obj['LastModified']
        return r


def make_storage(default_root, is_prod):
    """Choisit le backend à partir des variables d'environnement."""
    backend = os.environ.get('STORAGE_BACKEND', '').strip().lower()
    if not backend:
        backend = 's3' if os.environ.get('S3_BUCKET') else 'local'

    if backend == 's3':
        bucket = os.environ.get('S3_BUCKET')
        if not bucket:
            raise RuntimeError('STORAGE_BACKEND=s3 : la variable S3_BUCKET est obligatoire.')
        return S3Storage(
            bucket=bucket,
            endpoint_url=os.environ.get('S3_ENDPOINT_URL'),
            region=os.environ.get('S3_REGION'),
            access_key=os.environ.get('S3_ACCESS_KEY_ID'),
            secret_key=os.environ.get('S3_SECRET_ACCESS_KEY'),
            prefix=os.environ.get('S3_KEY_PREFIX', ''),
        )
    if backend != 'local':
        raise RuntimeError(f'STORAGE_BACKEND inconnu : {backend!r} (valeurs : local, s3).')

    root = os.environ.get('UPLOADS_DIR')
    volume = os.environ.get('RAILWAY_VOLUME_MOUNT_PATH')
    if not root and volume:
        root = str(Path(volume) / 'uploads')
    persistent = bool(root)
    if is_prod and not persistent and os.environ.get('ALLOW_EPHEMERAL_UPLOADS') != '1':
        # Sur Railway, le disque du conteneur est effacé à chaque déploiement.
        raise RuntimeError(
            "Production : les médias seraient perdus au prochain déploiement. Configurez un bucket "
            "S3 (S3_BUCKET...), ou un volume Railway (UPLOADS_DIR), ou ALLOW_EPHEMERAL_UPLOADS=1 "
            "pour accepter explicitement ce risque.")
    return LocalStorage(root or default_root)
