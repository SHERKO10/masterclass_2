"""
MFA / TOTP optionnel pour l'administration (Google Authenticator, Microsoft Authenticator, Authy...).

### SECURITY HARDENING
- Le secret TOTP est chiffré au repos (Fernet) : une fuite de la base seule ne suffit pas à le lire.
  Clé : MFA_ENCRYPTION_KEY si définie, sinon dérivée de SECRET_KEY.
- Anti-rejeu : un code déjà accepté (même pas de 30 s) est refusé ensuite.
- Tolérance d'horloge : ±1 pas (30 s).
"""
import base64
import hashlib
import hmac
import os
import time

import pyotp
from cryptography.fernet import Fernet, InvalidToken

STEP = 30
WINDOW = 1


def _fernet(secret_key):
    key = os.environ.get('MFA_ENCRYPTION_KEY') or secret_key
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(('mfa|' + key).encode()).digest()))


def new_secret():
    return pyotp.random_base32()


def encrypt(secret, secret_key):
    return _fernet(secret_key).encrypt(secret.encode()).decode()


def decrypt(token, secret_key):
    try:
        return _fernet(secret_key).decrypt(token.encode()).decode()
    except (InvalidToken, ValueError):
        return None


def uri(secret, username, issuer):
    return pyotp.TOTP(secret, interval=STEP).provisioning_uri(name=username, issuer_name=issuer)


def check(secret, code, last_step=None):
    """Retourne le pas TOTP accepté (int) ou None. Refuse tout pas <= last_step (rejeu)."""
    code = ''.join(ch for ch in (code or '') if ch.isdigit())
    if len(code) != 6 or not secret:
        return None
    totp = pyotp.TOTP(secret, interval=STEP)
    now = int(time.time())
    for off in range(-WINDOW, WINDOW + 1):
        t = now + off * STEP
        if hmac.compare_digest(totp.at(t), code):
            step = t // STEP
            if last_step is not None and step <= last_step:
                return None
            return step
    return None
