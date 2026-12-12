from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def now():
    return datetime.now(timezone.utc)


class Setting(db.Model):
    __tablename__ = 'settings'
    key = db.Column(db.String(60), primary_key=True)
    value = db.Column(db.Text, default='')


class AdminUser(db.Model):
    __tablename__ = 'users_admin'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(60), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    # SECURITY HARDENING : MFA/TOTP optionnel (NULL = MFA désactivé). Secret chiffré, jamais en clair.
    totp_secret = db.Column(db.String(255), nullable=True)
    totp_last_step = db.Column(db.BigInteger, nullable=True)
    # 'admin' : accès complet ; 'scanner' : équipe d'accueil, uniquement la page de contrôle des billets.
    role = db.Column(db.String(12), nullable=False, default='admin', server_default='admin')


class Pass(db.Model):
    __tablename__ = 'passes'
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(20), unique=True, nullable=False)
    nom = db.Column(db.String(60), nullable=False)
    description = db.Column(db.String(200), default='')
    features = db.Column(db.Text, default='')
    price_early = db.Column(db.Integer)
    price_student = db.Column(db.Integer)
    price_pro = db.Column(db.Integer)
    price_pro_early = db.Column(db.Integer)          # Early Bird professionnel (optionnel)
    parent_code = db.Column(db.String(20))           # pass inclus en totalité (progression)
    capacite = db.Column(db.Integer)                 # nombre max d'unités vendues (NULL = illimité)
    places = db.Column(db.Integer, default=1, nullable=False)
    ordre = db.Column(db.Integer, default=0, nullable=False)
    actif = db.Column(db.Boolean, default=True, nullable=False)


class GroupTariff(db.Model):
    """Tarif de groupe extensible : un pass, un seuil de quantité, une catégorie, un prix par personne."""
    __tablename__ = 'tarifs_groupe'
    id = db.Column(db.Integer, primary_key=True)
    pass_code = db.Column(db.String(20), nullable=False, index=True)
    min_qty = db.Column(db.Integer, default=5, nullable=False)
    categorie = db.Column(db.String(10), default='tous', nullable=False)   # tous | etudiant | pro
    prix = db.Column(db.Integer, nullable=False)
    actif = db.Column(db.Boolean, default=True, nullable=False)


class Registration(db.Model):
    __tablename__ = 'inscriptions'
    id = db.Column(db.String(20), primary_key=True)
    nom = db.Column(db.String(80), nullable=False)
    prenom = db.Column(db.String(80), nullable=False)
    email = db.Column(db.String(160), nullable=False, index=True)
    telephone = db.Column(db.String(24), nullable=False)
    pass_code = db.Column('pass', db.String(20), nullable=False)
    categorie = db.Column(db.String(10), nullable=False)
    organisation = db.Column(db.String(120), default='')
    montant = db.Column(db.Integer, nullable=False)   # historique : toujours égal à montant_total
    quantite = db.Column(db.Integer, default=1, nullable=False, server_default='1')
    montant_unitaire = db.Column(db.Integer)
    montant_total = db.Column(db.Integer)
    tarif_applique = db.Column(db.String(12), default='standard')
    places = db.Column(db.Integer, default=1, nullable=False)   # places physiques = quantité × places du pass
    statut = db.Column(db.String(12), default='en_attente', nullable=False)
    token = db.Column(db.String(32), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=now)


class Speaker(db.Model):
    __tablename__ = 'intervenants'
    id = db.Column(db.Integer, primary_key=True)
    nom = db.Column(db.String(120), nullable=False)
    role = db.Column(db.String(160), nullable=False)
    organisation = db.Column(db.String(160), default='')
    bio = db.Column(db.Text, default='')
    photo = db.Column(db.String(120), default='')
    ordre = db.Column(db.Integer, default=0, nullable=False)


class Partner(db.Model):
    __tablename__ = 'partenaires'
    id = db.Column(db.Integer, primary_key=True)
    nom = db.Column(db.String(120), nullable=False)
    categorie = db.Column(db.String(30), nullable=False)
    logo = db.Column(db.String(120), default='')
    lien_web = db.Column(db.String(300), default='')
    description = db.Column(db.Text, default='')
    tags = db.Column(db.String(200), default='')
    ordre = db.Column(db.Integer, default=0, nullable=False)


class Slot(db.Model):
    __tablename__ = 'programme'
    id = db.Column(db.Integer, primary_key=True)
    debut = db.Column(db.String(10), nullable=False)
    fin = db.Column(db.String(10), default='')
    titre = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, default='')
    type = db.Column(db.String(12), default='autre', nullable=False)
    ordre = db.Column(db.Integer, default=0, nullable=False)


class Objective(db.Model):
    __tablename__ = 'objectifs'
    id = db.Column(db.Integer, primary_key=True)
    titre = db.Column(db.String(120), nullable=False)
    texte = db.Column(db.Text, default='')
    ordre = db.Column(db.Integer, default=0, nullable=False)


class Message(db.Model):
    __tablename__ = 'messages'
    id = db.Column(db.Integer, primary_key=True)
    nom = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(160), nullable=False)
    sujet = db.Column(db.String(160), default='')
    message = db.Column(db.Text, nullable=False)
    lu = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=now)


class Block(db.Model):
    __tablename__ = 'blocs'
    id = db.Column(db.Integer, primary_key=True)
    section = db.Column(db.String(20), nullable=False, index=True)
    titre = db.Column(db.String(200), nullable=False)
    texte = db.Column(db.Text, default='')
    valeur = db.Column(db.String(20), default='')
    ordre = db.Column(db.Integer, default=0, nullable=False)


class Slide(db.Model):
    __tablename__ = 'galerie'
    id = db.Column(db.Integer, primary_key=True)
    zone = db.Column(db.String(20), default='accueil', nullable=False)
    titre = db.Column(db.String(160), default='')
    legende = db.Column(db.String(300), default='')
    image = db.Column(db.String(120), default='')
    ordre = db.Column(db.Integer, default=0, nullable=False)
