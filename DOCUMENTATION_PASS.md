# Refonte inscriptions & pass

## 1. Analyse fonctionnelle
Avant : 1 réservation = 1 pass, `montant` unique, `places` fixe. Maintenant : 1 réservation = N pass du même type.
Le navigateur n'envoie que `pass`, `categorie`, `quantite`. Le serveur (module `pricing.py`) calcule tout :
`prix unitaire = min(tarif de base, meilleur tarif groupe applicable)` ; `total = unitaire × quantité` ; `places = quantité × places du pass`.
Tarif de base : Étudiant standard / Étudiant Early Bird / Pro standard / Pro Early Bird (optionnel), chacun éditable dans l'admin.
Tarifs groupe : table dédiée (pass, seuil de quantité, catégorie `tous|etudiant|pro`, prix par personne). Ajouter un palier = une ligne dans l'admin, sans code.
Progression : chaque pass référence `parent_code`; « Tout le Pass X » est ajouté automatiquement en tête de la liste.

## 2. Données
passes : + price_pro_early INT, parent_code VARCHAR(20), capacite INT
inscriptions : + quantite INT NOT NULL DEFAULT 1, montant_unitaire INT, montant_total INT, tarif_applique VARCHAR(12)  (`montant` conservé = montant_total)
tarifs_groupe (nouvelle) : id, pass_code, min_qty, categorie, prix, actif
settings : + max_quantity (défaut 50) ; capacity par défaut 180

## 3. Migration (automatique au démarrage, idempotente)
ALTER TABLE ... ADD COLUMN pour les colonnes manquantes ; anciennes lignes : quantité 1, unitaire = total = ancien montant.
Pass existants : parent_code et capacités par défaut posés seulement s'ils sont vides ; le contenu n'est remplacé que s'il est encore identique à l'ancien contenu d'origine (vos modifications admin sont préservées). Tarifs groupe Recon/Exploit créés une seule fois (marqueurs `_mig_*` dans settings).

## 4. Administration
Dashboard : capacité totale / confirmées / en attente / places restantes par pass.
Inscriptions : colonnes Qté, Prix unitaire, Montant total ; filtres `qte`, `qmin`, `qmax` ; CSV : Quantité, Montant unitaire FCFA, Montant total FCFA, Tarif appliqué.
Pass et tarifs : 4 prix distincts, capacité, pass inclus. Nouveau menu « Tarifs de groupe ». Validations : prix/capacité non négatifs, boucle de progression refusée, pass inconnu refusé.

## 5. PostgreSQL
Compatible (DDL standard). Les inscriptions sont sérialisées par `pg_advisory_xact_lock` : deux requêtes simultanées ne peuvent pas dépasser capacité globale ni capacité du pass. Aucun nouvel index requis à cette échelle.
