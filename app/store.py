"""Files under DATA_DIR: drivers, printer definitions and the audit log."""
import csv
import datetime
import io
import ipaddress
import json
import re
import shutil
import threading
import uuid
import zipfile
from pathlib import Path, PurePosixPath

from .cups import MODELS as CUPS_MODELS
from .inf import printer_models

MAX_BYTES = 500 * 1024 * 1024
MAX_FILES = 5000
DUPLEX = {"": "", "simplex": "OneSided", "duplex": "TwoSidedLongEdge", "duplex-short": "TwoSidedShortEdge",
          "onesided": "OneSided", "twosidedlongedge": "TwoSidedLongEdge", "twosidedshortedge": "TwoSidedShortEdge"}
TRISTATE = {"": None, "1": True, "0": False}


class Invalid(ValueError):
    pass


class Store:
    def __init__(self, root):
        self.root = Path(root)
        (self.root / "drivers").mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()

    def _read(self, name):
        path = self.root / name
        return json.loads(path.read_text()) if path.exists() else {}

    def _write(self, name, value):
        tmp = self.root / (name + ".tmp")
        tmp.write_text(json.dumps(value, indent=2))
        tmp.replace(self.root / name)

    def audit(self, user, action, detail):
        entry = {"time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                 "user": user, "action": action, "detail": detail}
        with self.lock, open(self.root / "audit.log", "a") as f:
            f.write(json.dumps(entry) + "\n")

    def drivers(self):
        return self._read("drivers.json")

    def driver_dir(self, driver_id):
        return self.root / "drivers" / driver_id

    def add_driver(self, filename, fileobj):
        """Unpack an uploaded zip and record the printer models it provides."""
        driver_id = uuid.uuid4().hex
        target = self.driver_dir(driver_id)
        try:
            with zipfile.ZipFile(fileobj) as z:
                infos = z.infolist()
                if len(infos) > MAX_FILES or sum(i.file_size for i in infos) > MAX_BYTES:
                    raise Invalid("Driver archive is too large.")
                for info in infos:
                    p = PurePosixPath(info.filename.replace("\\", "/"))
                    if p.is_absolute() or ".." in p.parts or ":" in info.filename:
                        raise Invalid("Driver archive contains an unsafe path.")
                z.extractall(target)
            models = set()
            for inf in target.rglob("*"):
                if inf.suffix.lower() == ".inf" and inf.is_file():
                    found = printer_models(inf.read_bytes())
                    if found and not any(f.suffix.lower() == ".cat" for f in inf.parent.iterdir()):
                        raise Invalid(f"{inf.name} has no .cat file beside it, so Windows would reject it as unsigned.")
                    models.update(found)
            if not models:
                raise Invalid("No x64 printer models found in any .inf in the archive.")
        except zipfile.BadZipFile:
            raise Invalid("That file is not a zip archive.")
        except Exception:
            shutil.rmtree(target, ignore_errors=True)
            raise
        with self.lock:
            drivers = self.drivers()
            drivers[driver_id] = {"name": Path(filename).name, "models": sorted(models)}
            self._write("drivers.json", drivers)
        return driver_id

    def companions(self):
        return self._read("companions.json")

    def companion_dir(self, companion_id):
        return self.root / "companions" / companion_id

    def add_companion(self, filename, fileobj, name, setup, install_cmd, uninstall_cmd, detect_path):
        """Unpacks an uploaded companion installer -- e.g. a vendor status monitor or forms tool
        deployed alongside a printer's driver. PrintDeploy runs the admin's own install/uninstall
        command lines as-is; it never inspects or modifies this payload."""
        name = (name or "").strip() or Path(filename).stem
        if not re.fullmatch(r"[^\\,!\x00-\x1f]{1,120}", name):
            raise Invalid("Companion name cannot contain \\ , or !")
        setup, install_cmd, uninstall_cmd, detect_path = ((s or "").strip() for s in
                                                           (setup, install_cmd, uninstall_cmd, detect_path))
        companion_id = uuid.uuid4().hex
        target = self.companion_dir(companion_id)
        try:
            with zipfile.ZipFile(fileobj) as z:
                infos = z.infolist()
                if len(infos) > MAX_FILES or sum(i.file_size for i in infos) > MAX_BYTES:
                    raise Invalid("Companion archive is too large.")
                for info in infos:
                    p = PurePosixPath(info.filename.replace("\\", "/"))
                    if p.is_absolute() or ".." in p.parts or ":" in info.filename:
                        raise Invalid("Companion archive contains an unsafe path.")
                z.extractall(target)
            setup_path = target / PurePosixPath(setup.replace("\\", "/"))
            if not setup.strip() or ".." in PurePosixPath(setup.replace("\\", "/")).parts or not setup_path.is_file():
                raise Invalid(f"'{setup}' is not a file in the archive.")
            if not install_cmd.strip():
                raise Invalid("An install command is required.")
            if not re.fullmatch(r"[A-Za-z]:\\[^\x00-\x1f]{1,250}", detect_path.strip()):
                raise Invalid("Detection path must be a full Windows path, e.g. C:\\Program Files\\App\\app.exe")
        except zipfile.BadZipFile:
            raise Invalid("That file is not a zip archive.")
        except Exception:
            shutil.rmtree(target, ignore_errors=True)
            raise
        with self.lock:
            companions = self.companions()
            companions[companion_id] = {"id": companion_id, "name": name, "setup": setup.strip(),
                                        "install_cmd": install_cmd.strip(), "uninstall_cmd": uninstall_cmd.strip(),
                                        "detect_path": detect_path.strip(), "app_id": None}
            self._write("companions.json", companions)
        return companion_id

    def save_companion(self, companion):
        with self.lock:
            companions = self.companions()
            companions[companion["id"]] = companion
            self._write("companions.json", companions)

    def printers(self):
        return self._read("printers.json")

    def save_printer(self, printer):
        with self.lock:
            printers = self.printers()
            printers[printer["id"]] = printer
            self._write("printers.json", printers)

    def delete_printer(self, printer_id):
        with self.lock:
            printers = self.printers()
            printers.pop(printer_id, None)
            self._write("printers.json", printers)

    def import_csv(self, text):
        """Add or update printers by name. Returns (saved count, list of problems)."""
        rows = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
        missing = {"name", "address", "model"} - set(rows.fieldnames or [])
        if missing:
            raise Invalid("CSV is missing columns: " + ", ".join(sorted(missing)))
        saved, problems = 0, []
        for line, row in enumerate(rows, start=2):
            row = {k: (v or "").strip() for k, v in row.items() if k}
            existing = next((i for i, p in self.printers().items()
                             if p["name"].lower() == row["name"].lower()), None)
            driver = next((f"{i}|{row['model']}" for i, d in self.drivers().items()
                           if row["model"] in d["models"]), "")
            form = {**row, "driver": driver, "protocol": row.get("protocol") or "raw",
                    "port": row.get("port") or "9100", "intent": row.get("intent") or "required",
                    "groups": row.get("groups", "").replace(";", "\n"),
                    "subnets": row.get("subnets", "").replace(";", " ")}
            try:
                if not driver:
                    raise Invalid(f"No uploaded driver provides model '{row['model']}'.")
                self.save_printer(self.validate(form, existing))
                saved += 1
            except Invalid as e:
                problems.append(f"Line {line}: {e}")
        return saved, problems

    def validate(self, form, printer_id=None):
        """Turn submitted form fields into a printer definition."""
        get = lambda k: (form.get(k) or "").strip()
        printers = self.printers()
        name, address, protocol = get("name"), get("address"), get("protocol")
        if not re.fullmatch(r"[^\\,!\x00-\x1f]{1,120}", name):
            raise Invalid("Printer name is required and cannot contain \\ , or !")
        if any(p["name"].lower() == name.lower() and i != printer_id for i, p in printers.items()):
            raise Invalid("Another printer already has that name.")
        if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", address):
            raise Invalid("Address must be an IPv4 address or host name.")
        if re.fullmatch(r"[\d.]+", address):
            try:
                ipaddress.IPv4Address(address)
            except ValueError:
                raise Invalid("That IPv4 address is not valid.")
        if protocol not in ("raw", "lpr"):
            raise Invalid("Choose a protocol.")
        port, queue = 9100, ""
        if protocol == "raw":
            if not get("port").isdigit() or not 0 < int(get("port")) < 65536:
                raise Invalid("Port must be a number from 1 to 65535.")
            port = int(get("port"))
        else:
            queue = get("queue")
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", queue):
                raise Invalid("LPR needs a queue name (letters, digits, . _ -).")
        driver_id, _, model = get("driver").partition("|")
        if model not in self.drivers().get(driver_id, {}).get("models", []):
            raise Invalid("Choose a driver model.")
        subnets = []
        for s in re.split(r"[\s,]+", get("subnets")):
            if s:
                try:
                    subnets.append(str(ipaddress.IPv4Network(s)))
                except ValueError:
                    raise Invalid(f"'{s}' is not a subnet like 10.1.0.0/16.")
        groups = [g.strip() for g in get("groups").splitlines() if g.strip()]
        intent = get("intent")
        if intent not in ("required", "available", "uninstall"):
            raise Invalid("Choose how to assign it.")
        target_type = get("target_type") or "group"
        if target_type not in ("group", "all_devices"):
            raise Invalid("Choose a target type.")
        if target_type == "group" and not groups:
            raise Invalid("Name at least one group, or target all devices.")
        filter_mode = get("filter_mode") or "include"
        if filter_mode not in ("include", "exclude"):
            raise Invalid("Choose include or exclude for the filter.")
        relay_via = get("relay_via")
        old = printers.get(printer_id, {})
        cups_model = get("cups_model") or old.get("cups_model") or next(iter(CUPS_MODELS))
        if cups_model not in CUPS_MODELS:
            raise Invalid("Choose a macOS/Linux driver from the list.")
        presets = []
        seen = {name.lower()}
        for line in get("presets").splitlines():
            line = line.strip()
            if not line:
                continue
            fields = [f.strip() for f in line.split("|")]
            fields += [""] * (4 - len(fields))
            pname, duplex, color, collate = fields[:4]
            if not pname or not re.fullmatch(r"[^\\,!|\x00-\x1f]{1,100}", pname):
                raise Invalid(f"'{pname}' is not a usable preset name.")
            if pname.lower() in seen:
                raise Invalid(f"Preset name '{pname}' is used twice (or matches the printer's own name).")
            seen.add(pname.lower())
            if duplex.lower() not in DUPLEX:
                raise Invalid(f"'{duplex}' is not a duplex mode (simplex, duplex, duplex-short, or blank).")
            if color not in TRISTATE or collate not in TRISTATE:
                raise Invalid("Preset color/collate must be 1, 0, or blank.")
            presets.append({"name": pname, "duplex": DUPLEX[duplex.lower()],
                            "color": TRISTATE[color], "collate": TRISTATE[collate]})
        companion_id = get("companion_id")
        if companion_id and companion_id not in self.companions():
            raise Invalid("Choose a valid companion app, or none.")
        return {"id": printer_id or uuid.uuid4().hex, "name": name, "address": address,
                "protocol": protocol, "port": port, "queue": queue, "driver_id": driver_id,
                "model": model, "subnets": subnets, "groups": groups, "intent": intent,
                "target_type": target_type, "filter_name": get("filter_name"), "filter_mode": filter_mode,
                "relay_via": relay_via, "cups_model": cups_model, "presets": presets,
                "companion_id": companion_id, "app_id": old.get("app_id"), "published": False}
