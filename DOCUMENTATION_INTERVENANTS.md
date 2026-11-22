# Page Intervenants : galerie + profils dédiés

## Fichiers modifiés
- app.py : routes /intervenant/<slug>, slugs, association aux créneaux (la route /intervenants est inchangée)
- templates/speakers.html : galerie sans biographie
- templates/speaker.html : NOUVEAU, page de profil
- templates/base.html : blocs `desc` et `head_extra` (SEO), lien actif du menu
- templates/index.html : la bande d'intervenants de l'accueil mène au profil
- static/css/style.css : cartes uniformes + page de profil
- tests/speakers_test.py : NOUVEAU (30 contrôles)

Aucun changement : base de données, tables, colonnes, données, administration, MFA, authentification, routes admin, Redis, Railway, PostgreSQL.

## Architecture
/intervenants (liste) → clic sur une carte → /intervenant/<slug> (profil). Pas de popup, de modale ni d'accordéon.
Le profil est une page indépendante : URL propre, partageable, ouvrable seule.

## Slugs (aucun champ ajouté)
Le slug est calculé à la volée depuis le nom : accents retirés (NFKD), minuscules, tout caractère non alphanumérique devient « - ».
  « Aïcha Dossou-Yovo » → aicha-dossou-yovo
Homonymes : le plus ancien (id le plus petit) garde le slug simple, les suivants reçoivent « -<id> ». Changer l'ordre d'affichage ne change donc jamais une URL.
Un nom sans lettres donne « intervenant ».
Après un renommage, un ancien lien se terminant par « -<id> » redirige en 301 vers la nouvelle adresse ; sinon 404.

## Interventions associées au programme
Aucun lien n'existe en base entre intervenants et créneaux. L'association est automatique : un créneau est associé si son titre ou sa description contient le nom complet de l'intervenant, ou tous les mots de son nom (sans accents, sans « Dr / M. / Mme »).
Pour lier un intervenant à un créneau, il suffit donc de citer son nom dans le titre ou la description du créneau, depuis l'admin existante.
Affiché : horaire, titre, catégorie (Ouverture, Red Team, Blue Team, Panel, Pause, Accueil, Programme).

## SEO
URL canonique, titre « Nom · Intervenant », meta description (début de la biographie), balises Open Graph (dont la photo), JSON-LD schema.org/Person.

## Responsive
Galerie : grille auto-fill (1 à 4 colonnes) à lignes de hauteur égale ; photo en ratio fixe 4/5 ; nom, rôle (2 lignes max) et organisation (1 ligne) à hauteurs réservées ; bouton toujours en bas. Mesuré : 4 cartes à 559 px, boutons au même pixel, même avec rôle très long ou organisation vide.
Profil : desktop photo sticky + informations ; mobile en colonne (photo, nom, fonction, organisation, biographie, interventions) ; photo réduite sous 480 px.

## Compatibilité PostgreSQL / Railway
Uniquement des lectures SQLAlchemy sur les tables existantes (Speaker, Slot) : aucun DDL, aucune migration, aucune écriture. Pas de nouvelle dépendance, de variable d'environnement ni de route admin. Les URL sont construites avec url_for (ProxyFix et HTTPS inchangés).
