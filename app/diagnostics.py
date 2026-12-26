"""A self-check page: whether this install's own configuration and subsystems look sane, the
same questions a human would ask while onboarding a new printer or chasing down why a feature
isn't working. Pure functions over `env` + `store`, so a specific environment never needs to be
running for this to be tested.

This is config/wiring sanity, not a guarantee -- "VAULT_KEY parses as a Fernet key" is not the
same as "every credential encrypted under it today is readable," and "a token was acquired" is
not the same as "every permission this app needs is consented." Treat FAIL as "definitely look at
this" and OK as "nothing obviously wrong," not as a clean bill of health.
"""
import datetime
import shutil

from cryptography.fernet import Fernet


def _check(name, status, detail):
    return {"name": name, "status": status, "detail": detail}


def _age_minutes(iso):
    try:
        return (datetime.datetime.now(datetime.timezone.utc) - datetime.datetime.fromisoformat(iso)).total_seconds() / 60
    except (ValueError, TypeError):
        return None


def run(store, env, token_fn=None):
    checks = []

    # Core Intune publishing path
    intunewin = shutil.which(env.get("INTUNEWIN_BIN") or "intunewin")
    checks.append(_check("Packaging (.intunewin)", "ok" if intunewin else "fail",
                        intunewin or "The intunewin tool was not found on PATH or INTUNEWIN_BIN. Publishing will fail."))

    if token_fn:
        try:
            checks.append(_check("Microsoft Graph", "ok" if token_fn() else "fail",
                                "Acquired a token." if token_fn() else "No token came back; sign-in or app credentials may be wrong."))
        except Exception as e:
            checks.append(_check("Microsoft Graph", "fail", f"Could not acquire a token: {e}"))
    else:
        checks.append(_check("Microsoft Graph", "warn", "No admin signed in this session to check with."))

    # Vault
    key = env.get("VAULT_KEY")
    if not key:
        checks.append(_check("Credential vault", "warn", "VAULT_KEY is not set. Saved logins, SNMP communities and the console proxy are unavailable."))
    else:
        try:
            Fernet(key.encode())
            checks.append(_check("Credential vault", "ok", "VAULT_KEY parses as a valid Fernet key."))
        except (ValueError, TypeError):
            checks.append(_check("Credential vault", "fail", "VAULT_KEY is set but is not a valid Fernet key."))

    # Printers: orphaned driver references
    drivers = store.drivers()
    printers = store.printers()
    orphaned = [p["name"] for p in printers.values() if p.get("driver_id") and p["driver_id"] not in drivers]
    if orphaned:
        checks.append(_check("Printer/driver consistency", "fail", f"Printers reference a missing driver: {', '.join(orphaned)}."))
    else:
        checks.append(_check("Printer/driver consistency", "ok", f"{len(printers)} printer(s), all referencing an uploaded driver."))

    # Discovery and relay
    from . import discovery as discovery_mod
    d = discovery_mod.settings(store)
    if not d["enabled"]:
        checks.append(_check("Discovery agent", "warn", "Discovery is off."))
    else:
        installed = store._read("findings.json").get("installed", {})
        ages = [a for a in (_age_minutes(v.get("seen")) for v in installed.values() if isinstance(v, dict)) if a is not None]
        if not ages:
            checks.append(_check("Discovery agent", "warn", "Discovery is on, but no device has reported in yet. Check the Win32 app assigned, and the device group."))
        elif min(ages) > 24 * 60:
            checks.append(_check("Discovery agent", "warn", f"Discovery is on, but the most recent report is {int(min(ages))} minutes old."))
        else:
            checks.append(_check("Discovery agent", "ok", f"Most recent device report {int(min(ages))} minute(s) ago."))

    relay_targets = {p.get("relay_via") for p in printers.values() if p.get("relay_via")}
    if relay_targets:
        jobs = store._read("relay_jobs.json") if hasattr(store, "_read") else {}
        stale = [j for j in (jobs or {}).values() if j.get("status") == "pending" and (_age_minutes(j.get("created")) or 0) > 5]
        if stale:
            checks.append(_check("Relay agents", "warn", f"{len(stale)} relay job(s) have waited over 5 minutes. "
                                 f"Check that {', '.join(sorted(relay_targets))} {'is' if len(relay_targets) == 1 else 'are'} online and running the agent."))
        else:
            checks.append(_check("Relay agents", "ok", f"Printers relay through: {', '.join(sorted(relay_targets))}. No jobs stuck waiting."))

    # Scan manager
    if env.get("SCAN_ENABLED", "").lower() == "true":
        checks.append(_check("Scan manager", "ok" if env.get("SCAN_SMTP_PORT") else "warn",
                            f"Configured to listen on port {env.get('SCAN_SMTP_PORT', '2525')}. "
                            "This only confirms configuration, not that the listener is actually bound -- "
                            "check the container's logs at startup for a bind error."))
    else:
        checks.append(_check("Scan manager", "warn", "Off (SCAN_ENABLED is not true)."))

    # AI onboarding
    if env.get("ALLOW_AI_ONBOARDING", "").lower() == "true":
        checks.append(_check("AI onboarding", "ok" if env.get("AI_API_KEY") else "fail",
                            "Enabled." if env.get("AI_API_KEY") else "ALLOW_AI_ONBOARDING is true but AI_API_KEY is not set, so it will stay off."))
    else:
        checks.append(_check("AI onboarding", "warn", "Off (ALLOW_AI_ONBOARDING is not true)."))

    return checks
