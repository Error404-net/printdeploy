"""Build the .intunewin for one printer and read what Intune needs from it."""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from xml.etree import ElementTree

DEVICE = Path(__file__).parent / "device"
TOOL = os.environ.get("INTUNEWIN_BIN", "intunewin")


def device_config(printer):
    keys = ("id", "name", "address", "protocol", "port", "queue", "model", "subnets")
    config = {k: printer[k] for k in keys}
    config["presets"] = printer.get("presets") or []
    blob = json.dumps([config, printer["driver_id"]], sort_keys=True).encode()
    config["revision"] = hashlib.sha256(blob).hexdigest()[:16]
    return config


def script(name, config):
    encoded = base64.b64encode(json.dumps(config).encode()).decode()
    return (DEVICE / name).read_text().replace("__CONFIG__", encoded)


def build(printer, driver_dir):
    files = {n: (DEVICE / n).read_bytes() for n in ("Install-Printer.ps1", "Uninstall-Printer.ps1", "Follow.ps1")}
    files["printer.json"] = json.dumps(device_config(printer), indent=2).encode()
    return pack(files, "Install-Printer.ps1", driver_dir)


def companion_config(companion):
    keys = ("id", "install_cmd", "uninstall_cmd", "detect_path")
    config = {k: companion[k] for k in keys}
    config["revision"] = hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()[:16]
    return config


def build_companion(companion_dir, setup):
    """Packs an uploaded companion installer's own files as-is -- no generated scripts. Intune
    runs the admin's own install/uninstall command lines and a native file-existence detection
    rule (see publisher.companion_body), so there is nothing printer-specific to inject here."""
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "src"
        shutil.copytree(companion_dir, src)
        return _pack_src(src, setup)


def pack(files, setup, driver_dir=None):
    """Returns (encrypted content, metadata for the Graph upload)."""
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "src"
        src.mkdir()
        if driver_dir:
            shutil.copytree(driver_dir, src / "Driver")
        for name, data in files.items():
            (src / name).write_bytes(data)
        return _pack_src(src, setup)


def _pack_src(src, setup):
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "app.intunewin"
        subprocess.run([TOOL, "pack", str(src), str(out), "--setup-file", setup, "--quiet"],
                       check=True, capture_output=True, timeout=600)
        with zipfile.ZipFile(out) as z:
            xml = ElementTree.fromstring(z.read("IntuneWinPackage/Metadata/Detection.xml"))
            content = z.read("IntuneWinPackage/Contents/IntunePackage.intunewin")
    enc = xml.find("EncryptionInfo")
    fields = {"encryptionKey": "EncryptionKey", "macKey": "MacKey",
              "initializationVector": "InitializationVector", "mac": "Mac",
              "profileIdentifier": "ProfileIdentifier", "fileDigest": "FileDigest",
              "fileDigestAlgorithm": "FileDigestAlgorithm"}
    return content, {"size": int(xml.findtext("UnencryptedContentSize")),
                     "encryption": {k: enc.findtext(v) for k, v in fields.items()}}
