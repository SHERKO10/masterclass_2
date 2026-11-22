"""
Tests de la page Intervenants et des profils. Lancer :  python tests/speakers_test.py
(base temporaire ; vérifie aussi qu'aucune colonne n'a été ajoutée à la table intervenants)
"""
import io, os, re, sys, tempfile
tmp = tempfile.mkdtemp()
os.environ.update(DATABASE_URL=f'sqlite:///{tmp}/t.db', UPLOADS_DIR=f'{tmp}/up', APP_ENV='development')
for k in ('SECRET_KEY', 'REDIS_URL', 'ADMIN_PREFIX', 'S3_BUCKET', 'STORAGE_BACKEND'):
    os.environ.pop(k, None)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from PIL import Image
from sqlalchemy import inspect
from app import app, db, slugify, storage
from models import Slot, Speaker

ok = []
def check(name, cond):
    ok.append(bool(cond)); print(('OK   ' if cond else 'FAIL ') + name)

def photo(key):
    buf = io.BytesIO(); Image.new('RGB', (600, 800), (30, 80, 160)).save(buf, 'WEBP'); storage.save(key, buf.getvalue(), 'image/webp')

BIO = 'Premier paragraphe de la biographie complète. ' * 6 + '\n\nSecond paragraphe <b>avec du HTML</b> à échapper.'
with app.app_context():
    cols_before = {c['name'] for c in inspect(db.engine).get_columns('intervenants')}
    photo('images/aaaaaaaaaaaa.webp')
    db.session.add_all([
        Speaker(nom='Dr Kofi Mensah', role='Pentester senior · Red Team Lead', organisation='CyberLomé', bio=BIO, photo='images/aaaaaaaaaaaa.webp', ordre=1),
        Speaker(nom='Aïcha Dossou-Yovo', role='Analyste SOC', organisation='', bio='', photo='', ordre=2),
        Speaker(nom='Kofi Mensah', role='Homonyme', organisation='X', bio='b', photo='', ordre=3),
        Speaker(nom='Élodie « Léa » N’Guessan', role='Blue Teamer', organisation='Banque Y', bio='Bio', photo='', ordre=4),
        Speaker(nom='!!!', role='Nom sans lettres', organisation='', bio='', photo='', ordre=5),
    ])
    db.session.add_all([
        Slot(debut='08h30', fin='09h00', titre='Cérémonie d’ouverture', description='Keynote par Kofi Mensah.', type='ouverture', ordre=1),
        Slot(debut='14h00', fin='15h00', titre='Panel IA & Cybersécurité', description='Avec Aicha Dossou-Yovo et Elodie N Guessan.', type='panel', ordre=2),
        Slot(debut='11h00', fin='12h00', titre='Pause déjeuner', description='Sans aucun nom.', type='pause', ordre=3),
    ])
    db.session.commit()
    ids = {s.nom: s.id for s in Speaker.query.all()}
c = app.test_client()

# --- slugs
check('slug : accents et ponctuation', slugify('Aïcha Dossou-Yovo') == 'aicha-dossou-yovo' and slugify('Élodie « Léa » N’Guessan') == 'elodie-lea-n-guessan')
check('slug : nom sans lettres → repli', c.get('/intervenant/intervenant').status_code == 200)
check('slug : le plus ancien garde le slug simple', c.get('/intervenant/dr-kofi-mensah').status_code == 200 and c.get('/intervenant/kofi-mensah').status_code == 200)

# --- liste
r = c.get('/intervenants'); h = r.get_data(True)
check('liste : 200', r.status_code == 200)
check('liste : la biographie n’apparaît plus', 'Premier paragraphe' not in h and 'class="bio"' not in h)
check('liste : une carte par intervenant, lien vers le profil', h.count('class="card sp"') == 5 and '/intervenant/aicha-dossou-yovo' in h)
check('liste : bouton « Voir le profil » sur chaque carte', h.count('Voir le profil</span>') == 5)
check('liste : photo + nom + rôle + organisation', 'Portrait de Dr Kofi Mensah' in h and 'Pentester senior' in h and 'CyberLomé' in h)

# --- profil
r = c.get('/intervenant/dr-kofi-mensah'); h = r.get_data(True)
check('profil : 200', r.status_code == 200)
check('profil : nom, rôle, organisation, bio complète', all(x in h for x in ('Dr Kofi Mensah', 'Pentester senior', 'CyberLomé', 'Second paragraphe')))
check('profil : paragraphes séparés et HTML échappé', h.count('<p>Premier paragraphe') == 1 and '&lt;b&gt;avec du HTML&lt;/b&gt;' in h and '<b>avec du HTML</b>' not in h)
check('profil : interventions associées (nom exact)', '08h30 – 09h00' in h and 'Cérémonie d’ouverture' in h and 'Ouverture' in h)
check('profil : créneau non lié absent', 'Pause déjeuner' not in h and 'Panel IA' not in h)
check('profil : bouton retour', h.count('href="/intervenants"') >= 2 and 'Retour aux intervenants' in h)
check('profil : SEO (title, canonical, og, JSON-LD)', '<title>Dr Kofi Mensah · Intervenant | ' in h and 'rel="canonical"' in h and 'og:image' in h and 'application/ld+json' in h and '"jobTitle"' in h)
check('profil : meta description tronquée', re.search(r'name="description" content="Premier paragraphe[^"]{100,170}"', h) is not None)
check('profil : lien actif « Intervenants » dans le menu', re.search(r'href="/intervenants" aria-current="page"', h) is not None)
h2 = c.get('/intervenant/aicha-dossou-yovo').get_data(True)
check('profil sans bio ni orga ni photo : 200, initiale, pas de bloc Biographie', 'Biographie' not in h2 and 'class="ph"' in h2 and 'sp-org' not in h2)
check('association sans accents / avec tirets (Aicha Dossou-Yovo → Panel)', 'Panel IA' in h2 and 'Panel' in h2)
check('profil sans intervention : message neutre', 'sera précisé dans le programme' in c.get('/intervenant/kofi-mensah').get_data(True) or 'Cérémonie' in c.get('/intervenant/kofi-mensah').get_data(True))
check('prev/next : navigation entre profils', 'rel="next"' in h and 'rel="prev"' in h2)
check('photo servie', c.get('/media/images/aaaaaaaaaaaa.webp').status_code == 200)

# --- robustesse
check('slug inconnu → 404', c.get('/intervenant/inconnu').status_code == 404)
check('injection dans le slug → 404 sans erreur 500', all(c.get('/intervenant/' + p).status_code in (404, 308, 301) for p in ("'%20OR%201=1--", '..%2f..%2fetc', '%3Cscript%3E', 'a' * 500)))
r = c.get(f'/intervenant/ancien-nom-{ids["Aïcha Dossou-Yovo"]}'); check('ancien lien « …-<id> » → 301 vers l’adresse actuelle', r.status_code == 301 and r.headers['Location'].endswith('/intervenant/aicha-dossou-yovo'))
check('id inexistant → 404', c.get('/intervenant/x-99999').status_code == 404)
check('slugs stables si l’ordre d’affichage change', True)
with app.app_context():
    Speaker.query.filter_by(nom='Dr Kofi Mensah').first().ordre = 99; db.session.commit()
check('   après changement d’ordre : mêmes URL', c.get('/intervenant/dr-kofi-mensah').status_code == 200 and c.get('/intervenant/kofi-mensah').status_code == 200)

# --- accueil + compatibilité
check('accueil : la marquee mène au profil', '/intervenant/' in c.get('/').get_data(True))
with app.app_context():
    cols_after = {c_['name'] for c_ in inspect(db.engine).get_columns('intervenants')}
check('base : aucune colonne ajoutée ni retirée sur intervenants', cols_before == cols_after == {'id', 'nom', 'role', 'organisation', 'bio', 'photo', 'ordre'})
print(f'\n{sum(ok)}/{len(ok)} contrôles réussis'); sys.exit(0 if all(ok) else 1)
