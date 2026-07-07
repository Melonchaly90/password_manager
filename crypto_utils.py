"""
crypto_utils.py
----------------
Handles all cryptography for the password manager:
  - Deriving a strong encryption key from the user's master password
  - Encrypting / decrypting stored account passwords
  - Verifying the master password on login without ever storing it

Security design:
  - The master password itself is NEVER stored anywhere.
  - A random 16-byte salt is generated once (per vault) and stored in the DB.
  - PBKDF2-HMAC-SHA256 with 390,000 iterations turns (master_password + salt)
    into a 32-byte key. This is slow on purpose, to resist brute forcing.
  - That key is used with Fernet (AES-128 in CBC mode + HMAC for integrity)
    to encrypt/decrypt every stored password.
  - To check the master password at login, we encrypt a known "verifier"
    string when the vault is created, and on login we try to decrypt it.
    If decryption fails (wrong key), the master password was wrong.
"""

import base64
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.fernet import Fernet, InvalidToken

PBKDF2_ITERATIONS = 390_000
SALT_SIZE = 16


def generate_salt() -> bytes:
    """Generate a new random salt for a new vault."""
    return os.urandom(SALT_SIZE)


def derive_key(master_password: str, salt: bytes) -> bytes:
    """
    Turn the master password + salt into a URL-safe base64-encoded key
    suitable for Fernet.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    key = kdf.derive(master_password.encode("utf-8"))
    return base64.urlsafe_b64encode(key)


def encrypt_text(plain_text: str, key: bytes) -> str:
    """Encrypt a string, returning a token safe to store as text in the DB."""
    f = Fernet(key)
    token = f.encrypt(plain_text.encode("utf-8"))
    return token.decode("utf-8")


def decrypt_text(token: str, key: bytes) -> str:
    """Decrypt a token back into the original string. Raises InvalidToken on failure."""
    f = Fernet(key)
    plain = f.decrypt(token.encode("utf-8"))
    return plain.decode("utf-8")


def verify_key(token: str, key: bytes) -> bool:
    """Return True if `key` can successfully decrypt `token` (i.e. is correct)."""
    try:
        decrypt_text(token, key)
        return True
    except InvalidToken:
        return False
