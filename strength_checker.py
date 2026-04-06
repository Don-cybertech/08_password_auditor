"""
strength_checker.py — Password Strength Scoring Engine
=======================================================
Analyses a password across multiple dimensions and returns
a detailed score breakdown.

Score dimensions:
  - Length          (0–25 pts)
  - Character sets  (0–25 pts)
  - Entropy         (0–20 pts)
  - Pattern penalty (deductions for common patterns)
  - Bonus points    (passphrase, mixed case variety)

Final score: 0–100
Grades: CRITICAL (0-19) | WEAK (20-39) | FAIR (40-59) | STRONG (60-79) | EXCELLENT (80-100)
"""

import re
import math
import string


# ── Grade thresholds ───────────────────────────────────────────────────────────

GRADES = [
    (80, "EXCELLENT", "#4caf50"),
    (60, "STRONG",    "#8bc34a"),
    (40, "FAIR",      "#ffd700"),
    (20, "WEAK",      "#ff8c00"),
    (0,  "CRITICAL",  "#ff4c4c"),
]

# Common weak patterns
COMMON_SEQUENCES  = ["123", "234", "345", "456", "567", "678", "789", "890",
                     "abc", "bcd", "cde", "def", "efg", "qwerty", "asdf",
                     "zxcv", "pass", "word", "admin", "login", "letmein"]
KEYBOARD_WALKS    = ["qwerty", "qwertyuiop", "asdfgh", "zxcvbn", "12345678"]
REPEATED_PATTERN  = re.compile(r"(.)\1{2,}")      # 3+ same chars in a row
YEAR_PATTERN      = re.compile(r"(19|20)\d{2}")
DATE_PATTERN      = re.compile(r"\d{2}[/\-\.]\d{2}[/\-\.]\d{2,4}")


# ── Entropy calculation ────────────────────────────────────────────────────────

def _charset_size(password: str) -> int:
    size = 0
    if re.search(r"[a-z]", password): size += 26
    if re.search(r"[A-Z]", password): size += 26
    if re.search(r"\d",    password): size += 10
    if re.search(r"[^a-zA-Z0-9]", password): size += 32
    return max(size, 1)


def _entropy(password: str) -> float:
    """Shannon entropy in bits."""
    cs = _charset_size(password)
    return len(password) * math.log2(cs)


# ── Individual scorers ─────────────────────────────────────────────────────────

def _score_length(pwd: str) -> tuple[int, str]:
    n = len(pwd)
    if n >= 20: return 25, f"Excellent length ({n} chars)"
    if n >= 16: return 20, f"Good length ({n} chars)"
    if n >= 12: return 15, f"Acceptable length ({n} chars)"
    if n >= 8:  return  8, f"Short ({n} chars — aim for 12+)"
    return 0, f"Too short ({n} chars — minimum 8)"


def _score_charset(pwd: str) -> tuple[int, str]:
    has_lower  = bool(re.search(r"[a-z]", pwd))
    has_upper  = bool(re.search(r"[A-Z]", pwd))
    has_digit  = bool(re.search(r"\d",    pwd))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", pwd))
    count = sum([has_lower, has_upper, has_digit, has_symbol])
    scores = {1: 5, 2: 10, 3: 18, 4: 25}
    types = []
    if has_lower:  types.append("lowercase")
    if has_upper:  types.append("uppercase")
    if has_digit:  types.append("digits")
    if has_symbol: types.append("symbols")
    return scores.get(count, 0), f"Uses {count}/4 character types: {', '.join(types)}"


def _score_entropy(pwd: str) -> tuple[int, str]:
    e = _entropy(pwd)
    if e >= 80: return 20, f"High entropy ({e:.0f} bits)"
    if e >= 60: return 15, f"Good entropy ({e:.0f} bits)"
    if e >= 40: return 10, f"Moderate entropy ({e:.0f} bits)"
    if e >= 28: return  5, f"Low entropy ({e:.0f} bits)"
    return 0, f"Very low entropy ({e:.0f} bits)"


def _score_patterns(pwd: str) -> tuple[int, list[str]]:
    """Returns a penalty (negative) and a list of warnings."""
    penalty  = 0
    warnings = []
    lower    = pwd.lower()

    for seq in COMMON_SEQUENCES:
        if seq in lower:
            penalty  += 15
            warnings.append(f"Contains common sequence: '{seq}'")
            break

    for walk in KEYBOARD_WALKS:
        if walk in lower:
            penalty  += 10
            warnings.append(f"Contains keyboard walk: '{walk}'")
            break

    if REPEATED_PATTERN.search(pwd):
        penalty  += 10
        warnings.append("Contains 3+ repeated characters in a row")

    if YEAR_PATTERN.search(pwd):
        penalty  += 8
        warnings.append("Contains a year (predictable)")

    if DATE_PATTERN.search(pwd):
        penalty  += 8
        warnings.append("Contains a date pattern (predictable)")

    if pwd.lower() in ("password", "password1", "p@ssword", "p@ssw0rd",
                       "admin", "admin123", "welcome", "welcome1", "letmein"):
        penalty  += 30
        warnings.append("This is a commonly used password")

    return -min(penalty, 40), warnings


def _score_bonus(pwd: str) -> tuple[int, list[str]]:
    """Bonus points for good practices."""
    bonus  = 0
    notes  = []
    words  = len(re.findall(r"[a-zA-Z]{3,}", pwd))
    if words >= 3:
        bonus += 5
        notes.append("Passphrase structure detected (+5)")
    if len(set(pwd)) / max(len(pwd), 1) > 0.75:
        bonus += 5
        notes.append("High character uniqueness (+5)")
    return bonus, notes


# ── Main analyser ──────────────────────────────────────────────────────────────

def analyse(password: str) -> dict:
    """
    Analyse *password* and return a full result dict.

    Keys:
      score        int   0-100
      grade        str   CRITICAL / WEAK / FAIR / STRONG / EXCELLENT
      grade_color  str   hex color
      length       int
      entropy      float bits
      breakdown    list  of {label, points, detail} dicts
      warnings     list  of warning strings
      suggestions  list  of improvement suggestions
    """
    len_pts,  len_msg  = _score_length(password)
    cs_pts,   cs_msg   = _score_charset(password)
    ent_pts,  ent_msg  = _score_entropy(password)
    pat_pts,  warnings = _score_patterns(password)
    bon_pts,  bon_msgs = _score_bonus(password)

    raw_score = len_pts + cs_pts + ent_pts + pat_pts + bon_pts
    score     = max(0, min(100, raw_score))

    grade, color = "CRITICAL", "#ff4c4c"
    for threshold, g, c in GRADES:
        if score >= threshold:
            grade, color = g, c
            break

    # Build suggestions
    suggestions = []
    if len(password) < 16:
        suggestions.append("Use at least 16 characters")
    if not re.search(r"[A-Z]", password):
        suggestions.append("Add uppercase letters")
    if not re.search(r"[a-z]", password):
        suggestions.append("Add lowercase letters")
    if not re.search(r"\d", password):
        suggestions.append("Add numbers")
    if not re.search(r"[^a-zA-Z0-9]", password):
        suggestions.append("Add special characters (!@#$%^&*)")
    if warnings:
        suggestions.append("Avoid predictable patterns and common words")
    if not suggestions:
        suggestions.append("Great password! Consider storing it in a password manager.")

    breakdown = [
        {"label": "Length",        "points": len_pts, "max": 25, "detail": len_msg},
        {"label": "Character sets","points": cs_pts,  "max": 25, "detail": cs_msg},
        {"label": "Entropy",       "points": ent_pts, "max": 20, "detail": ent_msg},
        {"label": "Patterns",      "points": pat_pts, "max":  0, "detail": f"{len(warnings)} pattern issue(s) found"},
        {"label": "Bonus",         "points": bon_pts, "max": 10, "detail": "; ".join(bon_msgs) or "No bonus"},
    ]

    return {
        "password":    password,
        "score":       score,
        "grade":       grade,
        "grade_color": color,
        "length":      len(password),
        "entropy":     round(_entropy(password), 1),
        "charset_size":_charset_size(password),
        "breakdown":   breakdown,
        "warnings":    warnings,
        "suggestions": suggestions,
    }
