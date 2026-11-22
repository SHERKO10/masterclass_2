"""Tarification côté serveur : seule source de vérité des prix.

Le navigateur n'envoie jamais de prix : uniquement un code de pass, une catégorie et une quantité.
Tout (prix unitaire, tarif groupe, total) est recalculé ici, à partir de la base de données.

Règle : prix unitaire = le plus bas entre
  - le tarif de base (étudiant standard / étudiant Early Bird / pro standard / pro Early Bird)
  - le meilleur tarif groupe applicable (quantité >= seuil, catégorie compatible).
Un tarif groupe n'est donc jamais plus cher que le tarif de base.
"""
from dataclasses import dataclass

CATEGORIES = ('etudiant', 'pro')
GROUP_CATS = ('tous', 'etudiant', 'pro')


@dataclass(frozen=True)
class Quote:
    unit: int          # prix unitaire appliqué (FCFA)
    total: int         # unit × quantité
    tarif: str         # 'standard' | 'early' | 'groupe'
    base: int          # tarif de base avant tarif groupe
    quantite: int


def base_price(p, cat, early):
    """Tarif de base d'un pass pour une catégorie. None = pass indisponible pour cette catégorie."""
    if cat == 'pro':
        if early and p.price_pro_early is not None:
            return p.price_pro_early, 'early'
        return p.price_pro, 'standard'
    if early and p.price_early is not None:
        return p.price_early, 'early'
    return p.price_student, 'standard'


def group_candidates(groups, code, cat, qty):
    return [g for g in groups if g.actif and g.pass_code == code and qty >= g.min_qty and g.categorie in ('tous', cat)]


def quote(p, cat, qty, early, groups):
    """Retourne un Quote, ou None si le pass n'est pas vendable à cette catégorie."""
    if cat not in CATEGORIES or not isinstance(qty, int) or qty < 1:
        return None
    base, tarif = base_price(p, cat, early)
    if base is None:
        return None
    unit = base
    best = min((g.prix for g in group_candidates(groups, p.code, cat, qty)), default=None)
    if best is not None and best < unit:
        unit, tarif = best, 'groupe'
    return Quote(unit=unit, total=unit * qty, tarif=tarif, base=base, quantite=qty)


def parse_qty(raw, maximum):
    """Quantité stricte : entier décimal positif, rien d'autre. Retourne (valeur|None, erreur|None)."""
    raw = (raw or '').strip()
    if not raw.isascii() or not raw.isdigit():
        return None, 'Quantité invalide.'
    n = int(raw)
    if n < 1 or n > maximum:
        return None, f'La quantité doit être comprise entre 1 et {maximum}.'
    return n, None


def features(p, by_code):
    """Contenu d'un pass présenté en progression : [(texte, hérité)].
    La première ligne « Tout le Pass X » est générée depuis parent_code."""
    own = [(l.strip(), False) for l in (p.features or '').splitlines() if l.strip()]
    parent = by_code.get(p.parent_code or '')
    if parent is not None and parent.code != p.code:
        return [(f'Tout le Pass {parent.nom}', True)] + own
    return own
