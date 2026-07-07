"""
password_generator.py
-----------------------
Generates cryptographically strong random passwords using Python's `secrets`
module (safe for security-sensitive purposes, unlike `random`).
"""

import secrets
import string


def generate_password(length: int = 16, use_upper=True, use_lower=True,
                       use_digits=True, use_symbols=True) -> str:
    if length < 4:
        length = 4

    pools = []
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_lower:
        pools.append(string.ascii_lowercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append("!@#$%^&*()-_=+[]{}?")

    if not pools:
        # fallback so we never crash if the user unchecks everything
        pools = [string.ascii_letters + string.digits]

    all_chars = "".join(pools)

    # Guarantee at least one character from each selected pool
    password_chars = [secrets.choice(pool) for pool in pools]
    while len(password_chars) < length:
        password_chars.append(secrets.choice(all_chars))

    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars[:length])


def password_strength_label(password: str) -> str:
    """A simple heuristic strength meter for UI feedback."""
    score = 0
    if len(password) >= 8:
        score += 1
    if len(password) >= 12:
        score += 1
    if any(c.islower() for c in password) and any(c.isupper() for c in password):
        score += 1
    if any(c.isdigit() for c in password):
        score += 1
    if any(c in "!@#$%^&*()-_=+[]{}?" for c in password):
        score += 1

    if score <= 2:
        return "Weak"
    elif score <= 4:
        return "Medium"
    else:
        return "Strong"
