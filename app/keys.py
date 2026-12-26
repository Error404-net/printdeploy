"""API keys: shown once, stored only as hashes, each limited to scopes and an expiry."""
import datetime
import hashlib
import re
import secrets

from .store import Invalid

SCOPES = {"security:audit": "Run the default-credential check (never returns passwords)",
          "printers:read": "List printers, drivers and publish status",
          "printers:write": "Add, change, remove and query printers",
          "discovery:read": "Read discovery findings",
          "publish": "Publish to Intune (needs ALLOW_API_PUBLISH)",
          "print:submit": "Send a file to a printer to print"}


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _digest(key):
    return hashlib.sha256(key.encode()).hexdigest()


def create(store, name, scopes, days):
    name = (name or "").strip()
    if not re.fullmatch(r"[^\x00-\x1f]{1,60}", name):
        raise Invalid("Give the key a name.")
    if not scopes or set(scopes) - set(SCOPES):
        raise Invalid("Choose at least one scope.")
    if not str(days).isdigit() or not 1 <= int(days) <= 365:
        raise Invalid("Expiry must be 1 to 365 days.")
    key = "pdk_" + secrets.token_urlsafe(32)
    with store.lock:
        keys = store._read("keys.json")
        keys[secrets.token_hex(6)] = {"name": name, "scopes": sorted(scopes), "hash": _digest(key),
                                      "expires": (_now() + datetime.timedelta(days=int(days))).isoformat()}
        store._write("keys.json", keys)
    return key


def listing(store):
    return {i: {k: v for k, v in e.items() if k != "hash"} for i, e in store._read("keys.json").items()}


def revoke(store, key_id):
    with store.lock:
        keys = store._read("keys.json")
        keys.pop(key_id, None)
        store._write("keys.json", keys)


def check(store, header):
    """The key's record for a valid `Bearer` header, else None."""
    if not header.startswith("Bearer pdk_"):
        return None
    digest = _digest(header[7:])
    for entry in store._read("keys.json").values():
        if secrets.compare_digest(entry["hash"], digest):
            return entry if datetime.datetime.fromisoformat(entry["expires"]) > _now() else None
    return None
