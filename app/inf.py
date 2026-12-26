"""Read printer model names from a driver INF."""
import codecs
import re


def _decode(raw: bytes) -> str:
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def _sections(text: str) -> dict:
    out, current = {}, None
    for line in text.splitlines():
        line = re.sub(r';(?=(?:[^"]*"[^"]*")*[^"]*$).*', "", line).strip()
        if line.startswith("[") and line.endswith("]"):
            current = out.setdefault(line[1:-1].strip().lower(), [])
        elif line and current is not None:
            current.append(line)
    return out


def printer_models(raw: bytes) -> list:
    """Model names offered to x64 Windows. Empty if this is not a printer INF."""
    s = _sections(_decode(raw))
    version = " ".join(s.get("version", [])).lower().replace(" ", "")
    if "class=printer" not in version and "{4d36e979-e325-11ce-bfc1-08002be10318}" not in version:
        return []
    strings = {}
    for line in s.get("strings", []):
        key, _, value = line.partition("=")
        strings[key.strip().lower()] = value.strip().strip('"')

    def resolve(token: str) -> str:
        token = token.strip().strip('"')
        return re.sub(r"%([^%]+)%", lambda m: strings.get(m[1].lower(), m[0]), token)

    models = set()
    for line in s.get("manufacturer", []):
        right = line.split("=", 1)[-1]
        base, *decorations = [p.strip().lower() for p in right.split(",")]
        names = [f"{base}.{d}" for d in decorations if d.startswith("ntamd64")] or [base]
        for name in names:
            for entry in s.get(name, []):
                if "=" in entry:
                    models.add(resolve(entry.split("=", 1)[0]))
    return sorted(models)
