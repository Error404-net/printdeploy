"""Setup script for macOS and Linux, which both print through CUPS."""
import re
import shlex

MODELS = {"drv:///sample.drv/generic.ppd": "Generic PostScript",
          "drv:///sample.drv/generpcl.ppd": "Generic PCL",
          "drv:///sample.drv/zebra.ppd": "Zebra ZPL",
          "everywhere": "IPP Everywhere (driverless)"}


def script(printer):
    model = printer.get("cups_model") or next(iter(MODELS))
    queue = re.sub(r"[^A-Za-z0-9_.-]+", "_", printer["name"]).strip("_") or "printer_" + printer["id"][:8]
    if model == "everywhere":
        uri = f"ipp://{printer['address']}/ipp/print"
    elif printer["protocol"] == "lpr":
        uri = f"lpd://{printer['address']}/{printer['queue']}"
    else:
        uri = f"socket://{printer['address']}:{printer['port']}"
    q = shlex.quote
    if printer["intent"] == "uninstall":
        return f"#!/bin/sh\nlpadmin -x {q(queue)} 2>/dev/null || true\n"
    return (f"#!/bin/sh\nset -e\nlpadmin -p {q(queue)} -D {q(printer['name'])} -v {q(uri)} "
            f"-m {q(model)} -o printer-is-shared=false -E\n")
