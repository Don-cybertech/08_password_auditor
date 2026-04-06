"""
password_generator.py — Strong Password Generator
==================================================
Two generation strategies:

  1. Random  — cryptographically random characters from a chosen charset
  2. Passphrase — N random words joined by a separator (easier to remember,
                  still very strong e.g. "correct-horse-battery-staple")

Uses Python's `secrets` module (cryptographically secure) — NOT random.
"""

import secrets
import string


# Built-in word list for passphrases (no file dependency)
WORDS = [
    "alpine","bridge","cipher","dragon","engine","falcon","garden","harbor",
    "impact","jacket","kernel","lantern","magnet","nebula","oracle","patrol",
    "quartz","rocket","shield","tunnel","update","vector","winter","xylem",
    "yellow","zenith","anchor","bronze","canvas","direct","empire","fossil",
    "gravel","hunter","intake","jungle","krypton","lumber","mirror","narrow",
    "offset","planet","quarry","riddle","silver","timber","unique","vacuum",
    "wallet","vertex","wizard","binary","cobalt","dagger","export","filter",
    "global","hybrid","indoor","signal","target","unlock","vision","window",
    "basket","breeze","canopy","defend","eleven","frozen","glitch","hidden",
    "insect","jigsaw","kitten","leader","mantle","ninja","output","pillar",
    "radar","server","thrown","uplink","vortex","whisky","xtreme","yankee",
]


def generate_random(
    length: int = 16,
    use_upper: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
) -> str:
    """Generate a cryptographically secure random password."""
    charset = string.ascii_lowercase
    if use_upper:   charset += string.ascii_uppercase
    if use_digits:  charset += string.digits
    if use_symbols: charset += "!@#$%^&*()-_=+[]{}|;:,.<>?"

    # Guarantee at least one of each required type
    required = [secrets.choice(string.ascii_lowercase)]
    if use_upper:   required.append(secrets.choice(string.ascii_uppercase))
    if use_digits:  required.append(secrets.choice(string.digits))
    if use_symbols: required.append(secrets.choice("!@#$%^&*()-_=+[]{}|;:,.<>?"))

    rest   = [secrets.choice(charset) for _ in range(length - len(required))]
    result = required + rest
    secrets.SystemRandom().shuffle(result)
    return "".join(result)


def generate_passphrase(
    word_count: int = 4,
    separator: str  = "-",
    capitalise: bool = True,
    add_number: bool = True,
) -> str:
    """Generate a memorable passphrase from random words."""
    words = [secrets.choice(WORDS) for _ in range(word_count)]
    if capitalise:
        words = [w.capitalize() for w in words]
    phrase = separator.join(words)
    if add_number:
        phrase += separator + str(secrets.randbelow(9000) + 1000)
    return phrase


def generate_pin(length: int = 6) -> str:
    """Generate a cryptographically secure numeric PIN."""
    return "".join([str(secrets.randbelow(10)) for _ in range(length)])
