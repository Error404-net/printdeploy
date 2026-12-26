"""Opt-in default-credential check and an encrypted vault for credentials an admin saves.

Checking default credentials against devices you do not own or administer is unauthorized access
in most jurisdictions. This only runs against printers already in this tool's own inventory
(uploaded, imported or found by your own discovery agents), and only when ALLOW_CRED_CHECK is set.
"""
import datetime
import os
import time

import requests
from cryptography.fernet import Fernet, InvalidToken

from .store import Invalid

# Small, publicly documented vendor defaults. Not a wordlist; one attempt per entry, in order,
# stopping at the first success.
DEFAULT_CREDS = [("admin", "admin"), ("admin", "password"), ("admin", "1234"), ("admin", ""),
                 ("admin", "printer"), ("admin", "00000000"), ("root", "admin"), ("admin", "apexlink")]
RECHECK_HOURS = 24


class VaultDisabled(Invalid):
    pass


def _fernet():
    key = os.environ.get("VAULT_KEY")
    if not key:
        raise VaultDisabled("Set VAULT_KEY to save credentials or use the console proxy.")
    try:
        return Fernet(key.encode())
    except (ValueError, TypeError):
        raise VaultDisabled("VAULT_KEY is not a valid Fernet key. Generate one with Fernet.generate_key().")


def _save(store, printer_id, kind, plaintext):
    token = _fernet().encrypt(plaintext.encode()).decode()
    with store.lock:
        vault = store._read("vault.json")
        entry = vault.get(printer_id)
        if not isinstance(entry, dict) or "token" in entry:
            entry = {}  # was the old flat (pre-"kinds") shape for this printer; start fresh under it
        entry[kind] = {"token": token, "saved": datetime.datetime.now(datetime.timezone.utc).isoformat()}
        vault[printer_id] = entry
        store._write("vault.json", vault)


def _read(store, printer_id, kind):
    vault = store._read("vault.json")
    entry = vault.get(printer_id)
    if isinstance(entry, dict) and "token" in entry and kind == "web":
        token = entry["token"]  # old flat shape, web creds only
    else:
        sub = (entry or {}).get(kind)
        if not sub:
            return None
        token = sub["token"]
    try:
        return _fernet().decrypt(token.encode()).decode()
    except (InvalidToken, VaultDisabled):
        return None


def save(store, printer_id, user, password):
    """Saves the printer's own web console login."""
    _save(store, printer_id, "web", f"{user}\n{password}")


def read(store, printer_id):
    """(user, password), or None if nothing is saved. Never exposed outside this process."""
    plain = _read(store, printer_id, "web")
    return tuple(plain.split("\n", 1)) if plain is not None else None


def save_snmp(store, printer_id, community):
    """Saves a per-printer SNMP community string, so bulk SNMP operations don't need it re-typed."""
    _save(store, printer_id, "snmp", community)


def read_snmp(store, printer_id):
    return _read(store, printer_id, "snmp")


def forget(store, printer_id, kind="web"):
    with store.lock:
        vault = store._read("vault.json")
        entry = vault.get(printer_id)
        if isinstance(entry, dict) and "token" in entry:
            if kind == "web":
                vault.pop(printer_id, None)
        elif isinstance(entry, dict):
            entry.pop(kind, None)
            if not entry:
                vault.pop(printer_id, None)
        store._write("vault.json", vault)


def has_saved(store, printer_id, kind="web"):
    entry = store._read("vault.json").get(printer_id)
    if not isinstance(entry, dict):
        return False
    return ("token" in entry and kind == "web") or kind in entry


def _try_login(address, user, password, timeout):
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{address}/", auth=(user, password), timeout=timeout, verify=False)
            if r.status_code < 400:
                return True
            if r.status_code not in (401, 403):
                return False  # no auth prompt here; trying the other scheme won't help
        except requests.RequestException:
            continue
    return False


def check_default(store, printer, allowed, delay=0.5, timeout=4, attempt=None):
    attempt = attempt or _try_login
    if not allowed:
        raise VaultDisabled("Default-credential checks are off. Set ALLOW_CRED_CHECK=true to enable them.")
    with store.lock:
        marks = store._read("cred_checks.json")
        last = marks.get(printer["id"])
        if last and (datetime.datetime.now(datetime.timezone.utc)
                     - datetime.datetime.fromisoformat(last)).total_seconds() < RECHECK_HOURS * 3600:
            raise Invalid(f"Already checked within {RECHECK_HOURS} hours. Wait, or check a different printer.")
        marks[printer["id"]] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        store._write("cred_checks.json", marks)

    found = None
    for user, password in DEFAULT_CREDS:
        if attempt(printer["address"], user, password, timeout):
            found = (user, password)
            break
        time.sleep(delay)  # spread attempts out; this is a hygiene check, not a brute force
    with store.lock:
        findings = store._read("cred_findings.json")
        findings[printer["id"]] = {"vulnerable": found is not None,
                                   "checked": datetime.datetime.now(datetime.timezone.utc).isoformat()}
        store._write("cred_findings.json", findings)
    return found


def finding(store, printer_id):
    return store._read("cred_findings.json").get(printer_id)
