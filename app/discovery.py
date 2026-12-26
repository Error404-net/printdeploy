"""Discovery settings, the agent package and the findings that agents report."""
import base64
import csv
import datetime
import hashlib
import io
import ipaddress
import json
import re
import secrets

from . import package, publisher, targets
from .store import Invalid

DEFAULTS = {"enabled": False, "inventory": True, "scan": False, "usage": False, "scanners": [], "interval_hours": 24,
            "community": "public", "subnets": [], "groups": [], "app_id": None, "token": None}
AGENT_FILES = ("Discovery.ps1", "Relay.ps1", "Install-Discovery.ps1", "Uninstall-Discovery.ps1")


def settings(store):
    with store.lock:
        s = {**DEFAULTS, **store._read("discovery.json")}
        if not s["token"]:
            s["token"] = secrets.token_urlsafe(32)
            store._write("discovery.json", s)
        return s


def save(store, **changes):
    with store.lock:
        store._write("discovery.json", {**settings(store), **changes})


def from_form(form):
    hours = form.get("interval_hours", "")
    if not hours.isdigit() or not 1 <= int(hours) <= 720:
        raise Invalid("Cadence must be 1 to 720 hours.")
    community = form.get("community", "").strip()
    if not re.fullmatch(r"[!-~]{1,64}", community):
        raise Invalid("SNMP community must be 1 to 64 characters without spaces.")
    subnets = []
    for s in re.split(r"[\s,]+", form.get("subnets", "")):
        if s:
            try:
                net = ipaddress.IPv4Network(s)
            except ValueError:
                raise Invalid(f"'{s}' is not a subnet.")
            if not net.is_private:
                raise Invalid(f"{s} is not a private network.")
            subnets.append(str(net))
    return {"enabled": "enabled" in form, "inventory": "inventory" in form, "scan": "scan" in form, "usage": "usage" in form,
            "scanners": [n.strip() for n in form.get("scanners", "").splitlines() if n.strip()],
            "interval_hours": int(hours), "community": community, "subnets": subnets,
            "groups": [g.strip() for g in form.get("groups", "").splitlines() if g.strip()]}


def publish(graph, store, url, progress):
    s = settings(store)
    if not s["groups"]:
        raise Invalid("Name at least one group of devices to run discovery.")
    progress("Checking groups")
    assignment_targets = targets.resolve(graph, {"type": "group", "groups": s["groups"]})
    files = {n: (package.DEVICE / n).read_bytes() for n in AGENT_FILES}
    revision = hashlib.sha256(b"".join(files.values()) + f"{url}|{s['token']}".encode()).hexdigest()[:16]
    files["config.json"] = json.dumps({"url": url, "token": s["token"], "revision": revision}).encode()
    detect = (package.DEVICE / "Detect-Discovery.ps1").read_text().replace("__CONFIG__", revision)
    body = publisher.win32_body(
        "PrintDeploy Discovery", "Reports installed and nearby printers", "printdeploy:discovery",
        "Install-Discovery.ps1", "Uninstall-Discovery.ps1", detect)
    progress("Building package")
    content, meta = package.pack(files, "Install-Discovery.ps1")
    publisher.publish_app(graph, s["app_id"], body, content, meta, assignment_targets, "required",
                          lambda app_id: save(store, app_id=app_id), progress)


def _text(value):
    return str(value)[:200] if isinstance(value, (str, int)) else ""


def _private(value):
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return ip.is_private and not (ip.is_loopback or ip.is_link_local)


def record(store, report):
    """Merge one agent report. Everything in it is untrusted."""
    if not isinstance(report, dict):
        raise Invalid("Report must be an object.")
    device = _text(report.get("device"))
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    lists = {k: [x for x in (report.get(k) or [])[:1024] if isinstance(x, dict)]
             if isinstance(report.get(k), list) else [] for k in ("installed", "found")}
    if not device:
        raise Invalid("Report has no device name.")
    with store.lock:
        data = store._read("findings.json")
        found, installed = data.setdefault("found", {}), data.setdefault("installed", {})
        installed[device] = {"seen": now, "printers": [
            {k: _text(p.get(k)) for k in ("name", "driver", "port", "address")} for p in lists["installed"]]}
        for f in lists["found"]:
            address = _text(f.get("address"))
            if not _private(address):
                continue
            entry = {k: _text(f.get(k)) for k in
                     ("model", "system", "serial", "web", "pages", "supply_level", "supply_max")}
            ports = f.get("ports") if isinstance(f.get("ports"), list) else [f.get("ports")]
            entry["ports"] = [p for p in ports if p in (9100, 515, 631)]
            old = found.get(address, {})
            found[address] = {**entry, "address": address, "device": device, "last_seen": now,
                              "first_seen": old.get("first_seen", now), "ignored": old.get("ignored", False)}
        if len(found) > 20000 or len(installed) > 20000:
            raise Invalid("Too many findings.")
        store._write("findings.json", data)
        if settings(store)["usage"]:
            _record_usage(store, device, report.get("usage"))


def _record_usage(store, device, jobs):
    with open(store.root / "usage.jsonl", "a") as f:
        for j in jobs[:1000] if isinstance(jobs, list) else []:
            if not isinstance(j, dict) or not isinstance(j.get("pages"), int) or not 0 <= j["pages"] <= 100000:
                continue
            f.write(json.dumps({"device": device, "time": _text(j.get("time")), "user": _text(j.get("user")),
                                "printer": _text(j.get("printer")), "pages": j["pages"]}) + "\n")


def usage_rows(store):
    path = store.root / "usage.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def usage_totals(rows, key):
    totals = {}
    for r in rows:
        t = totals.setdefault(r[key], [0, 0])
        t[0] += 1
        t[1] += r["pages"]
    return sorted(totals.items(), key=lambda kv: -kv[1][1])


def usage_csv(rows):
    safe = lambda v: "'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" else v   # no spreadsheet formulas
    out = io.StringIO()
    writer = csv.writer(out)
    columns = ("time", "user", "device", "printer", "pages")
    writer.writerow(columns)
    writer.writerows([safe(r[c]) for c in columns] for r in rows)
    return out.getvalue()


def ignore(store, address):
    with store.lock:
        data = store._read("findings.json")
        if address in data.get("found", {}):
            data["found"][address]["ignored"] = True
            store._write("findings.json", data)


def view(store):
    data = store._read("findings.json")
    managed = {p["address"] for p in store.printers().values()}
    found = sorted((f for f in data.get("found", {}).values() if not f["ignored"]),
                   key=lambda f: (f["address"] in managed, ipaddress.IPv4Address(f["address"])))
    return [{**f, "managed": f["address"] in managed} for f in found], data.get("installed", {})
