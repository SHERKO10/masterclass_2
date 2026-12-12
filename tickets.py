"""
Billets téléchargeables (PNG ou PDF) aux couleurs de Tech Campus Club.

Pillow uniquement (déjà une dépendance) : polices TTF embarquées dans static/fonts, QR via segno.
Format portrait 1080 × 1740 px : se partage sur WhatsApp (grand QR lisible sur écran de téléphone) ; le PDF est en A4.
"""
import io
from pathlib import Path

import segno
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).parent / 'static'
FONTS = ROOT / 'fonts'

W, H = 1080, 1740
NIGHT, DEEP = (13, 27, 61), (8, 18, 43)
PK, YL, BL, GR = (214, 25, 90), (251, 187, 42), (75, 159, 220), (42, 168, 118)
WHITE, MUTED, SOFT = (255, 255, 255), (150, 170, 205), (214, 224, 242)

STATUS = {'confirme': ('CONFIRMÉ', GR)}


def _font(name, size):
    return ImageFont.truetype(str(FONTS / name), size)


def _tcc_bar(d, x, y, w, h):
    seg = w // 4
    for i, c in enumerate((PK, YL, BL, GR)):
        d.rectangle([x + i * seg, y, x + (i + 1) * seg - 1 if i < 3 else x + w - 1, y + h - 1], fill=c)


def _fit(d, text, font_name, max_w, start, minimum):
    size = start
    while size > minimum:
        f = _font(font_name, size)
        if d.textlength(text, font=f) <= max_w:
            return f
        size -= 2
    return _font(font_name, minimum)


def _wrap(d, text, font, max_w):
    lines, cur = [], ''
    for word in text.split():
        t = (cur + ' ' + word).strip()
        if d.textlength(t, font=font) <= max_w or not cur:
            cur = t
        else:
            lines.append(cur)
            cur = word
    if cur:
        lines.append(cur)
    return lines


def _chip(img, d, x, y, text, font, fill, fg=WHITE, pad=(26, 12)):
    w = int(d.textlength(text, font=font)) + pad[0] * 2
    h = font.size + pad[1] * 2
    d.rounded_rectangle([x, y, x + w, y + h], radius=h // 2, fill=fill)
    d.text((x + pad[0], y + pad[1] - 2), text, font=font, fill=fg)
    return x + w + 14, h


def _decor(img):
    """Formes translucides, clin d'œil aux affiches de la Masterclass."""
    o = Image.new('RGBA', img.size, (0, 0, 0, 0))
    d = ImageDraw.Draw(o)
    d.polygon([(560, -120), (1180, 280), (700, 560)], fill=PK + (46,))
    d.polygon([(-200, 120), (330, -40), (240, 420)], fill=BL + (34,))
    d.polygon([(780, 140), (1000, 20), (1080, 240)], fill=YL + (26,))
    for x, y, c in ((740, 70, YL), (948, 296, BL), (84, 372, GR), (990, 450, PK), (520, 330, BL)):
        d.regular_polygon((x, y, 9), 3, fill=c + (190,))
    img.alpha_composite(o)


def _qr_image(url, target):
    q = segno.make(url, error='m')
    mods = q.symbol_size(scale=1, border=1)[0]
    scale = max(4, target // mods)
    buf = io.BytesIO()
    q.save(buf, kind='png', scale=scale, border=1, dark='#0d1b3d', light='#ffffff')
    buf.seek(0)
    return Image.open(buf).convert('RGB')


def render_ticket(reg, pass_name, cfg, verify_url):
    """reg : Registration ; pass_name : libellé du pass ; cfg : dict des réglages du site ; retourne une image PIL RGB."""
    img = Image.new('RGBA', (W, H), NIGHT + (255,))
    _decor(img)
    d = ImageDraw.Draw(img)
    pad = 64

    # --- en-tête
    _tcc_bar(d, 0, 0, W, 14)
    logo = Image.open(ROOT / 'img' / 'logo.png').convert('RGBA')
    lh = 190
    logo = logo.resize((int(logo.width * lh / logo.height), lh), Image.LANCZOS)
    img.alpha_composite(logo, (pad, 64))
    tx = pad + logo.width + 40
    f_t = _font('Oxanium-Bold.ttf', 68)
    d.text((tx, 70), 'MASTERCLASS', font=f_t, fill=WHITE)
    d.text((tx, 144), 'CYBERSÉCURITÉ', font=f_t, fill=WHITE)
    _tcc_bar(d, tx, 238, 330, 8)
    d.text((tx, 262), 'De l’attaque à la résilience', font=_font('Onest-Regular.ttf', 32), fill=SOFT)

    # --- participant
    y = 400
    d.text((pad, y), 'BILLET D’ENTRÉE', font=_font('JetBrainsMono-SemiBold.ttf', 28), fill=PK)
    y += 54
    name = f'{reg.nom.upper()} {reg.prenom}'.strip()
    f = _fit(d, name, 'Oxanium-Bold.ttf', W - 2 * pad, 96, 54)
    lines = _wrap(d, name, f, W - 2 * pad)[:2]
    if len(lines) == 2:
        f = _font('Oxanium-Bold.ttf', max(54, f.size - 14))
        lines = _wrap(d, name, f, W - 2 * pad)[:2]
    for ln in lines:
        d.text((pad, y), ln, font=f, fill=WHITE)
        y += int(f.size * 1.14)
    if (reg.organisation or '').strip():
        y += 4
        d.text((pad, y), reg.organisation.strip()[:60], font=_font('Onest-Regular.ttf', 32), fill=SOFT)
        y += 46
    y += 26

    # --- pastilles
    f_chip = _font('JetBrainsMono-SemiBold.ttf', 27)
    cat = 'ÉTUDIANT' if reg.categorie == 'etudiant' else 'PROFESSIONNEL'
    x, h = _chip(img, d, pad, y, f'{pass_name.upper()} · {cat}', f_chip, PK)
    label, color = STATUS.get(reg.statut, ('', None))
    if color:
        x, _ = _chip(img, d, x, y, label, f_chip, color)
    qte = reg.quantite or 1
    if qte > 1:
        _chip(img, d, x, y, f'× {qte}', f_chip, BL, fg=DEEP)
    y += h + 44

    # --- détails
    f_l = _font('JetBrainsMono-SemiBold.ttf', 23)
    f_v = _font('Onest-SemiBold.ttf', 38)
    col_w = (W - 2 * pad - 30) // 2
    items = [('DATE', cfg.get('event_date', '')), ('HORAIRE', cfg.get('event_hours', '')),
             ('LIEU', cfg.get('venue', '')),
             ('PLACES', f'{qte} personne' + ('s' if qte > 1 else ''))]
    for i, (lab, val) in enumerate(items):
        cx = pad + (i % 2) * (col_w + 30)
        cy = y + (i // 2) * 128
        d.rounded_rectangle([cx, cy, cx + col_w, cy + 108], radius=22, fill=DEEP)
        d.rectangle([cx, cy + 22, cx + 6, cy + 86], fill=(PK, YL, BL, GR)[i])
        d.text((cx + 30, cy + 18), lab, font=f_l, fill=MUTED)
        fv = _fit(d, val, 'Onest-SemiBold.ttf', col_w - 56, 38, 24)
        d.text((cx + 30, cy + 52), val, font=fv, fill=WHITE)
    y += 2 * 128 + 28

    # --- perforation
    py = y + 6
    for xx in range(pad + 20, W - pad - 20, 26):
        d.rounded_rectangle([xx, py, xx + 12, py + 4], radius=2, fill=(72, 92, 140))
    d.ellipse([-30, py - 28, 30, py + 32], fill=DEEP)
    d.ellipse([W - 30, py - 28, W + 30, py + 32], fill=DEEP)

    # --- bloc QR (grand : le QR doit se lire depuis un écran de téléphone)
    top = py + 48
    bot = H - 110
    d.rounded_rectangle([pad, top, W - pad, bot], radius=40, fill=WHITE)
    size = min(bot - top - 200, 440)
    qr = _qr_image(verify_url, size)
    qx, qy = (W - qr.width) // 2, top + 36
    img.paste(qr, (qx, qy))
    yy = qy + qr.height + 22
    fr = _fit(d, reg.id, 'JetBrainsMono-SemiBold.ttf', W - 2 * pad - 80, 50, 28)
    d.text((W // 2, yy), reg.id, font=fr, fill=NIGHT, anchor='ma')
    yy += fr.size + 18
    d.text((W // 2, yy), 'Présentez ce QR code à l’entrée · Pass nominatif', font=_font('Onest-Regular.ttf', 28),
           fill=(54, 65, 82), anchor='ma')
    _tcc_bar(d, W // 2 - 90, min(yy + 52, bot - 26), 180, 8)

    # --- pied
    d.text((pad, H - 92), 'Tech Campus Club · IPNET Institute of Technology', font=_font('Onest-Regular.ttf', 28), fill=MUTED)
    _tcc_bar(d, 0, H - 14, W, 14)
    return img.convert('RGB')


def to_png(image):
    buf = io.BytesIO()
    image.save(buf, 'PNG', optimize=True)
    buf.seek(0)
    return buf


def to_pdf(image, title='Billet'):
    """PDF A4 (150 dpi) : billet centré, fond de la couleur du billet."""
    pw, ph = 1240, 1754
    page = Image.new('RGB', (pw, ph), NIGHT)
    scale = min(pw / image.width, ph / image.height)
    t = image.resize((int(image.width * scale), int(image.height * scale)), Image.LANCZOS)
    page.paste(t, ((pw - t.width) // 2, (ph - t.height) // 2))
    buf = io.BytesIO()
    page.save(buf, 'PDF', resolution=150.0, title=title, author='Tech Campus Club IPNET')
    buf.seek(0)
    return buf
