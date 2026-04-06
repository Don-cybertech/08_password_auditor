"""
breach_checker.py — HaveIBeenPwned Breach Detection
=====================================================
Uses the HIBP Pwned Passwords API with k-anonymity:

  1. SHA-1 hash the password
  2. Send only the FIRST 5 characters of the hash to the API
  3. API returns all hashes that start with those 5 chars
  4. We check locally if our full hash is in the results

This means the full password (and full hash) NEVER leaves your machine.
This is the same technique used by browsers like Chrome and Firefox.

API docs: https://haveibeenpwned.com/API/v3#PwnedPasswords
"""

import hashlib
import urllib.request
import urllib.error


HIBP_URL = "https://api.pwnedpasswords.com/range/{prefix}"
TIMEOUT  = 8   # seconds


def _sha1(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def check_breach(password: str) -> dict:
    """
    Check whether *password* appears in a known data breach.

    Returns:
        {
          "pwned":   bool,
          "count":   int,     # times seen in breaches (0 if not found)
          "error":   str|None # error message if API call failed
        }
    """
    sha1_hash = _sha1(password)
    prefix    = sha1_hash[:5]
    suffix    = sha1_hash[5:]

    url = HIBP_URL.format(prefix=prefix)
    req = urllib.request.Request(url, headers={"User-Agent": "PasswordAuditor/1.0"})

    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            body = resp.read().decode("utf-8")
    except urllib.error.URLError as exc:
        return {"pwned": False, "count": 0, "error": f"API unreachable: {exc.reason}"}
    except Exception as exc:
        return {"pwned": False, "count": 0, "error": str(exc)}

    # Each line: HASH_SUFFIX:COUNT
    for line in body.splitlines():
        parts = line.split(":")
        if len(parts) == 2 and parts[0].upper() == suffix:
            count = int(parts[1])
            return {"pwned": True, "count": count, "error": None}

    return {"pwned": False, "count": 0, "error": None}
