# Contrôle d'accès (scan des billets) et billets téléchargeables

## Comptes de l'équipe d'accueil
Admin → **Équipe d'accueil (scan)** : créer un compte (identifiant + mot de passe généré, affiché une seule fois), générer un nouveau mot de passe, supprimer.
Ces comptes se connectent sur la même page de connexion que l'administrateur et n'ouvrent que la page de scan : toute autre page de l'admin les renvoie vers le scan, et les actions (confirmer, supprimer, exporter…) leur sont refusées côté serveur.
Un nouveau mot de passe ou une suppression coupe immédiatement les sessions du compte.

## Scanner
Page `/<ADMIN_PREFIX>/scan` (aussi dans le menu admin). Appuyer sur « Activer la caméra », autoriser la caméra (https obligatoire, ce qui est le cas sur Railway). Le QR du billet est lu automatiquement.

| État de la réservation | Affichage |
|---|---|
| Confirmée | écran vert, coche animée, « ACCÈS AUTORISÉ », nom, pass, nombre de places (retour automatique après 4 s) |
| En attente | écran orange, sablier animé, « EN ATTENTE DE VALIDATION : veuillez patienter » |
| Annulée | écran rouge, croix animée, « ACCÈS REFUSÉ : réservation annulée » |
| Inconnue | écran rouge, « ACCÈS REFUSÉ : billet introuvable » |
| Problème réseau / session | écran gris, message explicite, bouton pour se reconnecter |

Sons et vibration accompagnent chaque résultat. Si la caméra ne marche pas, la saisie manuelle accepte la référence complète (TCC-2026-AB7K) ou ses 4 derniers caractères.
Chaque scan est journalisé (référence, résultat, compte).

## Billets téléchargeables
Admin → **Inscriptions** : pour chaque réservation **confirmée**, boutons « Billet PNG » (idéal pour WhatsApp) et « PDF » (A4, à imprimer). Le bouton « Tous les billets confirmés (.zip) » télécharge l'ensemble ; ajouter `?fmt=pdf` à l'adresse pour avoir des PDF.
Billet : logo et couleurs TCC, nom, pass, catégorie, quantité, date, horaire, lieu (repris des réglages du site), grand QR code et référence. Le QR contient l'adresse publique de vérification, déjà utilisée par les billets existants : les billets déjà envoyés restent valides.

## Limites connues
- Le scan **ne marque pas** un billet comme « déjà utilisé » : un même QR (capture d'écran partagée) donnera « Accès autorisé » à chaque lecture. Le nombre de places est affiché pour que l'agent compte les personnes.
- Les polices du billet sont dans `static/fonts` (licence SIL OFL).
