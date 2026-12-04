"""
Export / import complet du site (contenu + médias) pour le migrer vers une autre instance.

Archive .zip :
  manifest.json   version du format, date, nombre de lignes par table
  data.json       tables de contenu (et, si demandé, inscriptions + messages)
  media/images/…  médias référencés par les données (mêmes noms que sur le site)
  media/videos/…

Jamais exporté : comptes administrateurs (mots de passe, secrets MFA). Sur l'instance
cible, l'administrateur est créé comme d'habitude (ADMIN_USERNAME / ADMIN_PASSWORD).

L'import REMPLACE le contenu de l'instance cible. Il est validé en entier avant toute écriture,
et la base est modifiée dans une seule transaction (tout ou rien).
"""
import io
import json
import os
import tempfile
import zipfile
from datetime import date, datetime, timezone

from sqlalchemy import Boolean, DateTime, Integer, inspect, text
from sqlalchemy import String, Text

from content import SETTINGS
from models import (Block, GroupTariff, Message, Objective, Partner, Pass, Registration, Setting,
                    Slide, Slot, Speaker, db)
from storage import content_type, valid_key

FORMAT = 1
CONTENT = [('settings', Setting), ('passes', Pass), ('tarifs_groupe', GroupTariff), ('intervenants', Speaker),
           ('partenaires', Partner), ('programme', Slot), ('objectifs', Objective), ('blocs', Block),
           ('galerie', Slide)]
PERSONAL = [('inscriptions', Registration), ('messages', Message)]
MEDIA_COLUMNS = {'intervenants': 'photo', 'partenaires': 'logo', 'galerie': 'image'}
SETTING_KEYS = {s[0] for s in SETTINGS}

MAX_ENTRIES = 5000
MAX_JSON = 40 * 1024 * 1024
MAX_IMAGE = 12 * 1024 * 1024
MAX_VIDEO = 170 * 1024 * 1024
MAX_TEXT = 100_000


class BackupError(ValueError):
    """Message destiné à l'administrateur (français, sans détail technique)."""


# ---------------------------------------------------------------- export
def _cols(model):
    return [a.key for a in inspect(model).mapper.column_attrs]


def _plain(v):
    if isinstance(v, (datetime, date)):
        return v.isoformat()
    return v


def _rows(model):
    cols = _cols(model)
    order = [c for c in ('ordre', 'id') if c in cols]
    q = model.query
    if order:
        q = q.order_by(*[getattr(model, c) for c in order])
    return [{c: _plain(getattr(o, c)) for c in cols} for o in q.all()]


def build_archive(storage, include_personal=False):
    """Écrit l'archive dans un fichier temporaire. Retourne (chemin, résumé)."""
    tables = CONTENT + (PERSONAL if include_personal else [])
    data = {name: _rows(model) for name, model in tables}

    media = set()
    for row in data['settings']:
        if row['key'].startswith('media_') and valid_key(row['value'] or ''):
            media.add(row['value'])
    for table, col in MEDIA_COLUMNS.items():
        for row in data[table]:
            if valid_key(row.get(col) or ''):
                media.add(row[col])

    fd, path = tempfile.mkstemp(suffix='.zip', prefix='sauvegarde-')
    os.close(fd)
    missing = []
    try:
        with zipfile.ZipFile(path, 'w', allowZip64=True) as zf:
            for key in sorted(media):
                buf = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024)
                try:
                    storage.read_into(key, buf)
                except Exception:
                    missing.append(key)
                    buf.close()
                    continue
                buf.seek(0)
                with zf.open('media/' + key, 'w', force_zip64=True) as out:
                    while True:
                        chunk = buf.read(1024 * 1024)
                        if not chunk:
                            break
                        out.write(chunk)
                buf.close()
            manifest = {'format': FORMAT, 'created': datetime.now(timezone.utc).isoformat(),
                        'personal_data': include_personal,
                        'counts': {k: len(v) for k, v in data.items()}, 'media': len(media) - len(missing),
                        'media_missing': missing}
            zf.writestr('manifest.json', json.dumps(manifest, ensure_ascii=False, indent=1),
                        compress_type=zipfile.ZIP_DEFLATED)
            zf.writestr('data.json', json.dumps(data, ensure_ascii=False), compress_type=zipfile.ZIP_DEFLATED)
    except Exception:
        os.unlink(path)
        raise
    return path, manifest


# ---------------------------------------------------------------- import
class _Limited(io.RawIOBase):
    """Lecture bornée d'un fichier de l'archive (protège contre les archives piégées)."""

    def __init__(self, src, limit, head=b''):
        self.src, self.left, self.head = src, limit, head

    def readable(self):
        return True

    def readinto(self, b):
        if self.head:
            n = min(len(b), len(self.head))
            b[:n] = self.head[:n]
            self.head = self.head[n:]
            return n
        data = self.src.read(min(len(b), 1024 * 1024))
        self.left -= len(data)
        if self.left < 0:
            raise BackupError('Un fichier de l’archive est plus gros que prévu.')
        b[:len(data)] = data
        return len(data)


def _read_limited(zf, info, limit):
    if info.file_size > limit:
        raise BackupError(f'« {info.filename} » est trop volumineux.')
    out = bytearray()
    with zf.open(info) as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                return bytes(out)
            out += chunk
            if len(out) > limit:
                raise BackupError(f'« {info.filename} » est trop volumineux.')


def _check_value(col, value, where):
    t = col.type
    if value is None:
        if not col.nullable and not col.primary_key and col.default is None and col.server_default is None:
            raise BackupError(f'{where} : valeur manquante.')
        return None
    if isinstance(t, Boolean):
        if not isinstance(value, bool):
            raise BackupError(f'{where} : booléen attendu.')
    elif isinstance(t, Integer):
        if isinstance(value, bool) or not isinstance(value, int) or abs(value) > 2 ** 62:
            raise BackupError(f'{where} : nombre entier attendu.')
    elif isinstance(t, DateTime):
        try:
            return datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        except ValueError:
            raise BackupError(f'{where} : date invalide.')
    elif isinstance(t, (String, Text)):
        if not isinstance(value, str):
            raise BackupError(f'{where} : texte attendu.')
        if len(value) > MAX_TEXT or '\x00' in value:
            raise BackupError(f'{where} : texte invalide.')
    return value


def _parse(data, include_personal):
    """Valide data.json et retourne {nom_table: (Model, [dict attributs])}. Aucune écriture."""
    if not isinstance(data, dict):
        raise BackupError('data.json est invalide.')
    plan = {}
    wanted = CONTENT + (PERSONAL if include_personal else [])
    for name, model in wanted:
        rows = data.get(name)
        if rows is None:
            if name in dict(PERSONAL):
                continue            # archive exportée sans données personnelles
            raise BackupError(f'Table « {name} » absente de l’archive.')
        if not isinstance(rows, list) or len(rows) > 200_000:
            raise BackupError(f'Table « {name} » invalide.')
        cols = {a.key: a.columns[0] for a in inspect(model).mapper.column_attrs}
        out, seen = [], set()
        for i, row in enumerate(rows):
            if not isinstance(row, dict):
                raise BackupError(f'{name} : ligne {i + 1} invalide.')
            clean = {}
            for k, v in row.items():
                if k in cols:
                    clean[k] = _check_value(cols[k], v, f'{name} #{i + 1} {k}')
            pk = [k for k, c in cols.items() if c.primary_key]
            for k in pk:
                if clean.get(k) in (None, ''):
                    raise BackupError(f'{name} : ligne {i + 1} sans identifiant.')
            ident = tuple(clean[k] for k in pk)
            if ident in seen:
                raise BackupError(f'{name} : identifiant en double ({ident[0]}).')
            seen.add(ident)
            col = MEDIA_COLUMNS.get(name)
            if col and clean.get(col) and not valid_key(clean[col]):
                raise BackupError(f'{name} #{i + 1} : nom de fichier invalide.')
            if name == 'settings':
                if clean['key'] not in SETTING_KEYS:
                    continue        # réglage inconnu de cette version : ignoré
                if clean['key'].startswith('media_') and clean.get('value') and not valid_key(clean['value']):
                    raise BackupError('Un réglage média contient un nom de fichier invalide.')
            out.append(clean)
        plan[name] = (model, out)
    return plan


def _check_head(key, head):
    if key.endswith('.webp'):
        ok = head[:4] == b'RIFF' and head[8:12] == b'WEBP'
    else:
        ok = head[4:8] == b'ftyp'
    if not ok:
        raise BackupError(f'« {key} » n’est pas un fichier image/vidéo valide.')


def _reset_sequences():
    if db.engine.dialect.name != 'postgresql':
        return
    for _, model in CONTENT + PERSONAL:
        t = model.__table__
        pk = list(t.primary_key.columns)
        if len(pk) == 1 and isinstance(pk[0].type, Integer):
            db.session.execute(text(
                f"SELECT setval(pg_get_serial_sequence('{t.name}', '{pk[0].name}'), "
                f"COALESCE((SELECT MAX({pk[0].name}) FROM {t.name}), 0) + 1, false)"))


def restore_archive(fileobj, storage, include_personal=False):
    """Remplace le contenu du site par celui de l'archive. Retourne un résumé."""
    try:
        zf = zipfile.ZipFile(fileobj)
    except zipfile.BadZipFile:
        raise BackupError('Ce fichier n’est pas une archive .zip valide.')
    with zf:
        infos = {i.filename: i for i in zf.infolist() if not i.is_dir()}
        if len(infos) > MAX_ENTRIES:
            raise BackupError('Archive trop volumineuse (trop de fichiers).')
        if 'manifest.json' not in infos or 'data.json' not in infos:
            raise BackupError('Archive incomplète : manifest.json ou data.json manquant.')
        try:
            manifest = json.loads(_read_limited(zf, infos['manifest.json'], 1024 * 1024))
            data = json.loads(_read_limited(zf, infos['data.json'], MAX_JSON))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise BackupError('Archive illisible (JSON invalide).')
        if not isinstance(manifest, dict) or manifest.get('format') != FORMAT:
            raise BackupError('Version d’archive non prise en charge.')

        plan = _parse(data, include_personal)       # tout est validé avant la moindre écriture

        media = []
        for name, info in infos.items():
            if name.startswith('media/'):
                key = name[6:]
                if valid_key(key):
                    media.append((key, info))
        for key, info in media:
            if info.file_size > (MAX_IMAGE if key.endswith('.webp') else MAX_VIDEO):
                raise BackupError(f'« {key} » est trop volumineux.')

        have = {k for k, _ in media}
        referenced = set()
        for name, (_, rows) in plan.items():
            col = MEDIA_COLUMNS.get(name)
            for r in rows:
                if col and r.get(col):
                    referenced.add(r[col])
                if name == 'settings' and r['key'].startswith('media_') and r.get('value'):
                    referenced.add(r['value'])
        missing = sorted(referenced - have)

        # 1. médias (noms uniques : écrire un fichier ne peut rien casser, même si la suite échoue)
        copied = 0
        for key, info in media:
            with zf.open(info) as f:
                head = f.read(12)
                _check_head(key, head)
                limit = MAX_IMAGE if key.endswith('.webp') else MAX_VIDEO
                storage.save(key, io.BufferedReader(_Limited(f, limit, head)), content_type(key))
            copied += 1

    # 2. base de données : une seule transaction
    try:
        for name, (model, rows) in plan.items():
            db.session.query(model).delete()
            db.session.flush()
            db.session.add_all([model(**r) for r in rows])
        db.session.flush()
        _reset_sequences()
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise BackupError('Import annulé : la base de données a refusé certaines données. Rien n’a été modifié.')
    return {'counts': {n: len(r) for n, (_, r) in plan.items()}, 'media': copied, 'missing': missing,
            'personal': include_personal and 'inscriptions' in plan}
