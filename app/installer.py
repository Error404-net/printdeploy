"""First-run install: what happens once, the moment this app starts against an empty data
directory -- whether that container was started by a person running `docker compose up`, or by
a one-click listing in a cloud marketplace that provisioned the container for them. A real
one-click deploy provisions infrastructure (the container, its network, a place to store secrets)
*before* this code ever runs; this module is the part that happens the instant the app itself
boots: show exactly which Graph permissions it's about to ask the tenant admin to grant, generate
this instance's own secrets, and record that first run has happened.

The data store itself (app/store.py's Store) is already initialized by the time this runs --
its constructor creates the data directory on first use, same as it would for any other boot.
There is no separate "database" to stand up.
"""
import datetime
import secrets as secrets_mod

from cryptography.fernet import Fernet

# What this app will ask the tenant admin to consent to. Kept as one list so the install screen
# can never drift from what setup/New-AppRegistration.ps1 and app/main.py's SCOPES actually
# request -- this *is* the source those are meant to match, not a separate description of them.
REQUIRED_PERMISSIONS = [
    ("DeviceManagementApps.ReadWrite.All", "Create and update the Win32 app packages this tool publishes to Intune."),
    ("DeviceManagementConfiguration.ReadWrite.All", "Manage Intune assignment filters, used to target printers beyond named groups."),
    ("Group.ReadWrite.All", "Create and manage the Entra groups printers are assigned to (only ones with the chosen name prefix)."),
    ("Organization.Read.All", "Read the tenant's branding (logo, color) to theme this app to match."),
]
OPTIONAL_PERMISSIONS = [
    {"key": "standing_publish", "env": "ALLOW_API_PUBLISH",
     "permission": "DeviceManagementApps.ReadWrite.All (application permission -- standing, no admin needs to be signed in)",
     "detail": "Lets API keys publish to Intune with nobody signed in. Off by default; see the README before turning this on."},
    {"key": "scan_manager", "env": "SCAN_ENABLED",
     "permission": "Files.ReadWrite.All (application permission -- standing, every user's whole OneDrive)",
     "detail": "Needed only for the scan-to-OneDrive manager. The single biggest standing permission this app can hold. Off by default."},
    {"key": "ai_onboarding", "env": "ALLOW_AI_ONBOARDING",
     "permission": "(no Graph permission -- instead, outbound network access to an LLM API)",
     "detail": "Lets an LLM read a printer's own admin pages and propose configuration changes for you to approve. Off by default."},
]


def is_installed(store):
    return bool(store._read("install_state.json").get("installed_at"))


def generate_secrets():
    """Real entropy, generated fresh for this instance -- never a value baked into an image or
    a template default. VAULT_KEY is a Fernet key (32 url-safe base64 bytes); SECRET_KEY signs
    Flask's session cookie."""
    return {"VAULT_KEY": Fernet.generate_key().decode(), "SECRET_KEY": secrets_mod.token_urlsafe(32)}


def install(store, chosen_optional):
    """Marks this instance installed and records which optional, higher-trust permissions were
    granted at install time. Idempotent: calling it again just updates the record."""
    chosen = sorted(set(chosen_optional) & {o["key"] for o in OPTIONAL_PERMISSIONS})
    with store.lock:
        store._write("install_state.json", {
            "installed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "granted_optional": chosen,
        })
    return chosen
