"""
crypto_engine.py
================
Núcleo criptográfico do Cofre de Senhas.

Primitivas utilizadas:
- Argon2id  : derivação de chave a partir da master password (KDF)
- AES-256-GCM: cifragem autenticada de cada credencial
- os.urandom : geração de salt e nonce criptograficamente seguros
"""

import os
import base64
from argon2 import PasswordHasher
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ---------------------------------------------------------------------------
# Parâmetros Argon2id  (OWASP recomenda t≥1, m≥64MB, p≥4 para senhas)
# ---------------------------------------------------------------------------
ARGON2_TIME_COST    = 3        # iterações
ARGON2_MEMORY_COST  = 65536    # 64 MB
ARGON2_PARALLELISM  = 4        # threads
ARGON2_HASH_LEN     = 32       # 256 bits → chave AES-256
ARGON2_SALT_LEN     = 16       # 128 bits
ARGON2_NONCE_LEN    = 12       # 96 bits (padrão GCM)

# Hasher para verificar a master password armazenada
_ph = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_COST,
    parallelism=ARGON2_PARALLELISM,
)


# ---------------------------------------------------------------------------
# Master Password
# ---------------------------------------------------------------------------

def hash_master_password(master_password: str) -> str:
    """Retorna hash Argon2id da master password (para armazenar no BD)."""
    return _ph.hash(master_password)


def verify_master_password(stored_hash: str, master_password: str) -> bool:
    """Verifica master password contra o hash armazenado."""
    try:
        return _ph.verify(stored_hash, master_password)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Derivação de Chave (KDF)
# ---------------------------------------------------------------------------

def derive_key(master_password: str, salt: bytes) -> bytes:
    """
    Deriva uma chave AES-256 a partir da master password e um salt fixo
    (o salt é armazenado junto com os dados para reprodução determinística).
    """
    return hash_secret_raw(
        secret=master_password.encode(),
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_PARALLELISM,
        hash_len=ARGON2_HASH_LEN,
        type=Type.ID,
    )


# ---------------------------------------------------------------------------
# Cifragem / Decifragem AES-256-GCM
# ---------------------------------------------------------------------------

def encrypt_credential(plaintext: str, key: bytes) -> str:
    """
    Cifra 'plaintext' com AES-256-GCM.
    Retorna string base64 no formato: <nonce_b64>:<ciphertext_b64>
    """
    nonce = os.urandom(ARGON2_NONCE_LEN)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
    payload = base64.b64encode(nonce).decode() + ":" + base64.b64encode(ciphertext).decode()
    return payload


def decrypt_credential(payload: str, key: bytes) -> str:
    """
    Decifra payload no formato <nonce_b64>:<ciphertext_b64>.
    Lança exceção se autenticação falhar (tag GCM inválida → dados adulterados).
    """
    nonce_b64, ct_b64 = payload.split(":", 1)
    nonce      = base64.b64decode(nonce_b64)
    ciphertext = base64.b64decode(ct_b64)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None).decode()


# ---------------------------------------------------------------------------
# Gerador de senhas fortes
# ---------------------------------------------------------------------------

import string
import secrets

def generate_strong_password(length: int = 20) -> str:
    """Gera senha criptograficamente segura com letras, números e símbolos."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}|;:,.<>?"
    # Garante ao menos um de cada categoria
    password = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
        secrets.choice("!@#$%^&*()-_=+[]{}|;:,.<>?"),
    ]
    password += [secrets.choice(alphabet) for _ in range(length - 4)]
    secrets.SystemRandom().shuffle(password)
    return "".join(password)
