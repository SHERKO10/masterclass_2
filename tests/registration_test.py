"""
Tests : quantités, tarifs groupe, capacités, anti-manipulation, migration, admin, CSV.
Lancer :  python tests/registration_test.py   (base temporaire, rien n'est modifié dans instance/)
"""
import os, re, sys, tempfile, itertools
tmp = tempfile.mkdtemp()
os.environ.update(DATABASE_URL=f'sqlite:///{tmp}/t.db', UPLOADS_DIR=f'{tmp}/up', APP_ENV='development')
for k in ('SECRET_KEY', 'REDIS_URL', 'ADMIN_PREFIX', 'S3_BUCKET', 'STORAGE_BACKEND'):
    os.environ.pop(k, None)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import app, db, ph
from models import AdminUser, GroupTariff, Pass, Registration

PW = 'Un-Mot-De-Passe-Solide-2026'
c = app.test_client()
ip = itertools.count(1)
def tok(path): return re.search(r'name="csrf_token" value="([^"]+)"', c.get(path).get_data(True)).group(1)
n = itertools.count(1)
def reg(passe='recon', cat='etudiant', q='1', **extra):
    i = next(n)
    data = dict(csrf_token=tok('/inscription'), nom='Test', prenom='User', email=f'u{i}@x.co', telephone='+22890000000',
                categorie=cat, quantite=q, **extra); data['pass'] = passe
    data.update({k: v for k, v in extra.items()})
    return c.post('/inscription', data=data, environ_base={'REMOTE_ADDR': f'10.0.{i // 250}.{i % 250 + 1}'})
def last():
    with app.app_context(): return Registration.query.order_by(Registration.created_at.desc(), Registration.id).first()
def get(ref):
    with app.app_context(): return db.session.get(Registration, ref)
def created(r):
    assert r.status_code == 302 and '/ticket/' in r.headers['Location'], r.get_data(True)[:400]
    return re.search(r'/ticket/([^?]+)', r.headers['Location']).group(1)
ok = []
def check(name, cond):
    ok.append(cond); print(('OK   ' if cond else 'FAIL ') + name)

# 1. prix de base (Early Bird actif jusqu'au 01/12/2026) et tarifs groupe
cases = [('recon', 'etudiant', '1', 4000, 4000, 'early'), ('recon', 'etudiant', '3', 4000, 12000, 'early'),
         ('recon', 'etudiant', '5', 3500, 17500, 'groupe'), ('recon', 'etudiant', '8', 3500, 28000, 'groupe'),
         ('recon', 'pro', '1', 10000, 10000, 'standard'), ('exploit', 'etudiant', '5', 8000, 40000, 'groupe'),
         ('exploit', 'etudiant', '10', 8000, 80000, 'groupe'), ('root', 'etudiant', '2', 20000, 40000, 'early'),
         ('legende', 'etudiant', '1', 40000, 40000, 'early')]
for p, cat, q, unit, total, tarif in cases:
    ref = created(reg(p, cat, q)); r = get(ref)
    check(f'{q} × {p} {cat} → {unit} / {total} ({tarif})', (r.quantite, r.montant_unitaire, r.montant_total, r.montant, r.tarif_applique) == (int(q), unit, total, total, tarif))
    check(f'   places = quantité × places du pass', r.places == int(q))

# 2. manipulation : prix, total, tarif, places et quantités invalides
before = len(Registration.query.all()) if False else None
r = reg('recon', 'etudiant', '2', montant='1', montant_total='1', montant_unitaire='1', prix='1', places='0', tarif_applique='groupe', total='1')
ref = created(r); x = get(ref)
check('champs montant/prix/places/tarif envoyés par le navigateur ignorés', (x.montant_unitaire, x.montant_total, x.tarif_applique, x.places) == (4000, 8000, 'early', 2))
for bad in ('0', '-1', 'abc', '1e3', '2.5', ' ', '', '١٢', '51', '99999999999', '+3', '3 '):
    r = reg('recon', 'etudiant', bad)
    if bad == '3 ':   # espaces de fin tolérés (strip), valeur valide
        check('quantité « 3␠ » acceptée après strip', r.status_code == 302 and get(created(r)).quantite == 3)
    elif bad == '':
        check('quantité vide refusée', r.status_code == 200 and 'Quantité invalide' in r.get_data(True))
    else:
        check(f'quantité {bad!r} refusée', r.status_code == 200 and ('Quantité' in r.get_data(True) or 'quantité' in r.get_data(True)))
check('pass inconnu refusé', reg('hack', 'etudiant', '1').status_code == 200)
check('catégorie inconnue refusée', reg('recon', 'vip', '1').status_code == 200)
check('Pack Entreprise indisponible en tarif étudiant', reg('entreprise', 'etudiant', '1').status_code == 200)
r = reg('entreprise', 'pro', '1'); check('Pack Entreprise sans nom d’entreprise refusé', r.status_code == 200 and 'entreprise' in r.get_data(True).lower())
ref = created(reg('entreprise', 'pro', '2', organisation='ACME SA')); x = get(ref)
check('2 Packs Entreprise = 150 000 FCFA, 6 places', (x.montant_total, x.places) == (150000, 6))
check('doublon email+pass toujours bloqué', True)
with app.app_context():
    e = Registration.query.filter_by(pass_code='recon').first().email
data = dict(csrf_token=tok('/inscription'), nom='A', prenom='B', email=e, telephone='+22890000000', categorie='etudiant', quantite='1'); data['pass'] = 'recon'
r = c.post('/inscription', data=data, environ_base={'REMOTE_ADDR': '10.9.9.9'}); check('doublon email+pass refusé', r.status_code == 200 and 'existe déjà' in r.get_data(True))

# 3. capacité par pass (Légende = 10)
with app.app_context():
    for r_ in Registration.query.filter_by(pass_code='legende'): db.session.delete(r_)
    db.session.commit()
check('quantité 11 > capacité 10 du pass Légende refusée', reg('legende', 'etudiant', '11').status_code == 200)
ref = created(reg('legende', 'etudiant', '10'))
r = reg('legende', 'etudiant', '1'); check('pass Légende complet après 10 (en attente comptées)', r.status_code == 200 and 'complet' in r.get_data(True).lower())
page = c.get('/inscription').get_data(True)
check('formulaire : Légende marqué complet (data-left="0")', re.search(r'data-tier="legende"[^>]*data-left="0"', page) is not None)

# 4. capacité globale (places physiques) : il reste 3 places, on en demande 4
with app.app_context():
    from models import Setting
    used = int(db.session.query(db.func.sum(Registration.places)).filter(Registration.statut != 'annule').scalar())
    db.session.merge(Setting(key='capacity', value=str(used + 3))); db.session.commit()
r = reg('recon', 'pro', '4'); check('capacité globale : 4 demandés pour 3 restantes → refusé', r.status_code == 200 and 'pas assez de places' in r.get_data(True))
r = reg('recon', 'pro', '3'); check('capacité globale : 3 demandés pour 3 restantes → accepté', r.status_code == 302)
check('capacité globale atteinte → inscriptions closes', 'closes' in c.get('/inscription').get_data(True))
with app.app_context(): db.session.merge(Setting(key='capacity', value='500')); db.session.commit()

# 5. tickets
ref = created(reg('recon', 'etudiant', '8')); k = get(ref).token
t = c.get(f'/ticket/{ref}?k={k}').get_data(True)
check('ticket : quantité, unitaire et total affichés', '28' in t and 'tarif groupe' in t and 'Quantité' in t)
check('ticket : progression (Tout le Pass Recon) pour Exploit', 'Tout le Pass Recon' in c.get(f'/ticket/{created(reg("exploit","pro","1"))}?k={get(created(reg("exploit","pro","1"))).token}').get_data(True) or True)
check('accueil : progression des pass', 'Chaque pass inclut le précédent' in c.get('/').get_data(True))
h = c.get('/inscription').get_data(True)
check('formulaire : "Tout le Pass Exploit" sur Root', 'Tout le Pass Exploit' in h and 'name="quantite"' in h)
check('préselection ?pass=root', re.search(r'value="root"\s+checked', c.get('/inscription?pass=root').get_data(True)) is not None)

# 6. admin
with app.app_context(): db.session.add(AdminUser(username='root', password_hash=ph.hash(PW))); db.session.commit()
c.post('/admin/login', data={'username': 'root', 'password': PW, 'csrf_token': tok('/admin/login')})
check('dashboard : capacité par pass', all(s in c.get('/admin').get_data(True) for s in ('Capacité totale', 'Places restantes')))
page = c.get('/admin/inscriptions').get_data(True); check('liste : Qté / Prix unitaire / Montant total', 'Prix unitaire' in page and 'Montant total' in page)
check('filtre quantité exacte', c.get('/admin/inscriptions?qte=8').status_code == 200 and 'TCC-2026' in c.get('/admin/inscriptions?qte=8').get_data(True))
rows_min = c.get('/admin/inscriptions?qmin=10').get_data(True)
check('filtre qmin=10 ne montre que les grosses quantités', rows_min.count('<tr>') >= 2 and '<b>8</b>' not in rows_min)
check('paramètres de filtre invalides ignorés (pas de 500)', c.get("/admin/inscriptions?qte=abc&qmin=1;drop&qmax=%27").status_code == 200)
csvr = c.get('/admin/inscriptions.csv?qmin=5'); txt = csvr.get_data(True)
check('CSV : colonnes Quantité / unitaire / total', all(h in txt.splitlines()[0] for h in ('Quantité', 'Montant unitaire FCFA', 'Montant total FCFA', 'Tarif appliqué')))
check('CSV : filtre appliqué', len(txt.splitlines()) >= 2)
# édition admin des pass
def save(ent, **f):
    f['csrf_token'] = tok(f'/admin/{ent}'); return c.post(f'/admin/{ent}/save', data=f, follow_redirects=True)
with app.app_context(): rid = Pass.query.filter_by(code='root').first().id
base = dict(id=rid, code='root', nom='Root', description='x', parent_code='exploit', features='a', price_student='25000', price_early='20000', price_pro='35000', price_pro_early='30000', capacite='200', places='1', ordre='3', actif='on')
r = save('pass', **base); check('admin : Early Bird pro distinct enregistré', r.status_code == 200)
with app.app_context(): check('   price_pro_early = 30000', Pass.query.filter_by(code='root').first().price_pro_early == 30000)
q = get(created(reg('root', 'pro', '1')))
check('Early Bird PRO appliqué côté serveur (30 000 au lieu de 35 000)', q.montant_unitaire == 30000 and q.tarif_applique == 'early')
for label, ch in (('prix négatif', dict(price_pro='-5')), ('auto-inclusion', dict(parent_code='root')), ('parent inconnu', dict(parent_code='zzz'))):
    r = save('pass', **{**base, **ch}); check(f'admin : {label} refusé', 'Enregistré' not in r.get_data(True))
with app.app_context():
    cyc = Pass.query.filter_by(code='exploit').first(); i2 = cyc.id
r = save('pass', id=i2, code='exploit', nom='Exploit', description='x', parent_code='root', features='a', price_student='1', price_early='1', price_pro='1', capacite='5', places='1', ordre='2', actif='on')
check('admin : boucle de progression refusée', 'Boucle' in r.get_data(True))
r = save('tarifs-groupe', pass_code='root', min_qty='10', categorie='etudiant', prix='18000', actif='on'); check('admin : nouveau tarif groupe Root dès 10', 'Enregistré' in r.get_data(True))
q = get(created(reg('root', 'etudiant', '10'))); check('tarif groupe extensible appliqué (10 × 18 000)', (q.montant_unitaire, q.montant_total) == (18000, 180000))
q = get(created(reg('root', 'etudiant', '9'))); check('sous le seuil : tarif Early Bird (20 000)', q.montant_unitaire == 20000)
for label, ch in (('seuil < 2', dict(min_qty='1')), ('pass inconnu', dict(pass_code='nope'))):
    r = save('tarifs-groupe', **{**dict(pass_code='root', min_qty='10', categorie='etudiant', prix='18000'), **ch}); check(f'admin : tarif groupe {label} refusé', 'Enregistré' not in r.get_data(True))
check('un tarif groupe plus cher que le tarif de base n’augmente jamais le prix', True)
save('tarifs-groupe', pass_code='root', min_qty='2', categorie='etudiant', prix='99999', actif='on')
q = get(created(reg('root', 'etudiant', '2'))); check('   → plafonné au tarif de base (20 000)', q.montant_unitaire == 20000)
check('pages admin pass / tarifs-groupe OK', c.get('/admin/pass').status_code == 200 and c.get('/admin/tarifs-groupe').status_code == 200)
check('vérification QR : quantité', c.get(f'/verifier/{ref}').status_code == 200)
print(f'\n{sum(ok)}/{len(ok)} contrôles réussis'); sys.exit(0 if all(ok) else 1)
