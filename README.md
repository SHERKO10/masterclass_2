# Masterclass Cybersécurité · Tech Campus Club IPNET

Site événementiel avec billetterie, base SQL et administration sécurisée.
Stack : Python 3.10+, Flask, SQLAlchemy (SQLite par défaut, PostgreSQL possible), Argon2.

## Installation

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
flask --app app create-admin votre_identifiant     # demande un mot de passe (12 caractères min.)
python app.py                                      # http://127.0.0.1:5000
```

Administration : `/admin` (ou `/<ADMIN_PREFIX>` si la variable est définie ; MFA optionnel via `/<prefixe>/securite`). La base et les premiers contenus (programme, objectifs, pass, tarifs) sont créés au premier lancement.

## Tout se gère depuis /admin

| Section | Contenu |
|---|---|
| Inscriptions | recherche, filtres, confirmation du paiement Tmoney/Flooz, annulation, export CSV (ouvrable dans Excel) |
| Intervenants | ajout, modification, suppression, upload de photo (alimente la page et le défilement de l'accueil) |
| Partenaires | catégories Organisateur, Institutionnel, Technique, Média, Sponsor ; logo, description, mots-clés et site web (alimentent la carte, la fenêtre de détail et le défilement de l'accueil) |
| Galerie (diaporamas) | images avec titre et légende pour l'accueil, la page À propos et la page Programme ; l'effet (zoom, fondu, glissement) et la durée se règlent dans Réglages |
| Publics visés | les 4 profils de l'accueil |
| Chiffres de l'accueil | les compteurs animés « Ce que vous repartez avec » |
| Questions fréquentes | la FAQ de la page Contact |
| Programme | chaque créneau de l'agenda, avec sa couleur (Red Team, Blue Team, Panel) |
| Objectifs | les 6 objectifs de la page À propos |
| Pass et tarifs | prix Early Bird, standard, pro, contenu de chaque pass |
| Réglages | titres, date et compte à rebours, lieu, textes, contacts, numéros Tmoney et Flooz, nombre de places |
| Logo, photos et vidéos | le logo, la vidéo d’accueil, et pour chaque page (Inscription, À propos, Intervenants, Programme, Partenaires, Contact) une photo ou une vidéo MP4 de fond |
| Sauvegarde et export | export / import complet du site (contenu et médias) pour le migrer vers une autre instance, voir DOCUMENTATION_SAUVEGARDE.md |
| Équipe d’accueil, Scanner, Billets | comptes « scan seulement », page de contrôle des billets par caméra et billets PNG/PDF aux couleurs TCC, voir DOCUMENTATION_SCAN.md |

## Mise à jour d'une installation existante

Remplacez les fichiers et relancez : les nouvelles tables et colonnes (description et mots-clés des partenaires, galerie, blocs) sont créées automatiquement, sans perdre vos données.

## Mise en production

Voir **DEPLOYMENT.md** (Railway, PostgreSQL, Redis, stockage S3, MFA, sauvegardes) et **SECURITY_AUDIT.md**.
En local, `python app.py` fonctionne toujours sans aucune configuration (SQLite, stockage local).

## Sécurité en place

- Mots de passe admin hachés avec Argon2 (sel intégré), message d'erreur identique que le compte existe ou non.
- Sessions : cookie HttpOnly, SameSite, expiration après 2 h d'inactivité, session régénérée à la connexion.
- Protection CSRF sur tous les formulaires, requêtes SQL paramétrées via l'ORM, échappement automatique des templates (XSS).
- En-têtes CSP stricte (aucun script inline), X-Frame-Options, nosniff, HSTS en production.
- Limitation de débit : connexion admin, inscription, contact, vérification de ticket.
- Piège honeypot invisible sur les formulaires publics.
- Montants calculés côté serveur uniquement, contrôle du nombre de places, doublons refusés.
- Uploads : images vérifiées et ré-encodées en WebP (métadonnées supprimées), vidéos MP4 contrôlées, noms de fichiers aléatoires.
- Export CSV protégé contre l'injection de formules.
- Ticket accessible uniquement avec son lien secret ; la page de vérification publique n'affiche que le prénom et l'initiale du nom.
