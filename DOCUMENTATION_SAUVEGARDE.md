# Sauvegarde et migration du site vers une autre instance

## Depuis l'admin
Admin → **Sauvegarde et export**.

**Exporter** : télécharge un .zip contenant les réglages, pass et tarifs, intervenants, programme, partenaires, galerie, objectifs, publics, chiffres, FAQ, et toutes les photos et vidéos utilisées. Option : inclure les inscriptions et les messages (données personnelles).
Jamais exporté : les comptes administrateurs (mots de passe, secrets MFA).

**Importer** (sur l'instance cible) : choisir le .zip, saisir son mot de passe (et le code MFA s'il est activé), taper REMPLACER. Le contenu de l'instance est remplacé. Les inscriptions et messages ne sont remplacés que si la case est cochée ET si l'archive les contient. Les comptes administrateurs ne sont jamais modifiés.

## Migrer vers une nouvelle instance
1. Déployer la nouvelle instance (variables d'environnement, base vide, ADMIN_USERNAME / ADMIN_PASSWORD).
2. Sur l'ancienne instance : exporter (avec données personnelles si besoin).
3. Sur la nouvelle : se connecter, importer.
4. Vérifier les pages publiques, puis supprimer le .zip de vos ordinateurs s'il contient des données personnelles.

## En ligne de commande (gros fichiers, ou Railway CLI)
    flask export-site sauvegarde.zip [--personal]
    flask import-site sauvegarde.zip --yes [--personal]

## Sécurité
- Export et import réservés aux administrateurs connectés, protégés CSRF, avec limitation de débit (10 exports et 5 imports par heure).
- Import : mot de passe + code MFA + confirmation écrite. Chaque événement est journalisé.
- L'archive est validée en entier avant la moindre écriture : structure, types, colonnes connues, noms de fichiers, en-têtes image/vidéo, tailles maximales, nombre de fichiers. La base est modifiée dans une seule transaction (tout ou rien).
- Taille maximale d'un import : BACKUP_MAX_MB (600 par défaut).
- PostgreSQL : les compteurs d'identifiants sont recalés après l'import.
- Les médias de l'ancienne instance qui ne sont plus utilisés ne sont pas supprimés de la cible.
