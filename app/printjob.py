"""Submits a print job's bytes to a printer directly, or via the on-site relay for a printer the
server can't reach. Raw (port 9100) just needs the bytes; LPR (RFC 1179) needs a small control
file conversation first.
"""
import socket
import time

from .store import Invalid

MAX_RELAYED_BYTES = 3_000_000  # the relay job queue is for small control messages, not bulk transfer


def send_raw(address, port, data, timeout=15):
    with socket.create_connection((address, port), timeout=timeout) as s:
        s.sendall(data)


def send_lpr(address, queue, data, timeout=15, job_name="job", user="printdeploy"):
    """Minimal RFC 1179 client: one control file, one data file, no fancy status checking."""
    with socket.create_connection((address, 515), timeout=timeout) as s:
        s.settimeout(timeout)

        def cmd(line):
            s.sendall(line)
            ack = s.recv(1)
            if ack != b"\x00":
                raise Invalid("The printer's LPR queue rejected the job.")

        cmd(f"\x02{queue}\n".encode())
        control = f"H{socket.gethostname()}\nP{user}\nJ{job_name}\nldfA001{socket.gethostname()}\nUdfA001{socket.gethostname()}\nN{job_name}\n".encode()
        cmd(f"\x02{len(control)} cfA001{socket.gethostname()}\n".encode())
        cmd(control + b"\x00")
        cmd(f"\x03{len(data)} dfA001{socket.gethostname()}\n".encode())
        cmd(data + b"\x00")


def submit(store, printer, data, filename="job", relay_fn=None):
    if printer["protocol"] == "lpr":
        op, args = "lpr_print", {"address": printer["address"], "queue": printer["queue"],
                                 "data_b64": None, "job_name": filename}
    else:
        op, args = "raw_print", {"address": printer["address"], "port": printer["port"], "data_b64": None}

    if printer.get("relay_via"):
        if len(data) > MAX_RELAYED_BYTES:
            raise Invalid(f"That file is too large to relay through an on-site agent (limit {MAX_RELAYED_BYTES // 1_000_000} MB).")
        import base64
        args["data_b64"] = base64.b64encode(data).decode()
        result = relay_fn(store, printer["relay_via"], op, args)
        if result != "True":
            raise Invalid("The on-site agent could not deliver the job to the printer.")
        return

    if printer["protocol"] == "lpr":
        send_lpr(printer["address"], printer["queue"], data, job_name=filename)
    else:
        send_raw(printer["address"], printer["port"], data)
