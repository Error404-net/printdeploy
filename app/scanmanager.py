"""Opt-in scan-to-OneDrive: every scan-capable MFP can send a scan as an email (SMTP), which is
the one scan-destination method that doesn't need a vendor SDK or a hand-rolled SMB/FTP server.
This runs a minimal SMTP receiver, matches the recipient to an Entra user, and uploads the
attachment(s) to that user's OneDrive with Microsoft Graph.

Off unless SCAN_ENABLED is set. Needs the application permission Files.ReadWrite.All (app-only,
tenant-wide OneDrive write access) -- a materially bigger grant than anything else in this app.
Read the "Scan manager" section of the README before turning this on. This listener accepts
unauthenticated SMTP from anything that can reach it: bind it to an internal interface only, or
put a real mail relay in front that forwards just to this port from trusted sources.
"""
import datetime
import email
import logging
import re
import socket
import threading

import requests

MAX_MESSAGE_BYTES = 30_000_000
MAX_LINE_BYTES = 8192
GRAPH = "https://graph.microsoft.com/v1.0"


def _safe_filename(name):
    name = re.sub(r"[^A-Za-z0-9 ._-]", "_", name or "scan").strip() or "scan"
    return name[:150]


def resolve_user(graph_token_fn, local_part):
    """The recipient's local part (before @) must equal a user's mailNickname or UPN local part."""
    token = graph_token_fn()
    if not token or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", local_part or ""):
        return None
    r = requests.get(f"{GRAPH}/users", params={"$filter": f"mailNickname eq '{local_part}'", "$select": "id,displayName"},
                     headers={"Authorization": f"Bearer {token}"}, timeout=15)
    if r.status_code != 200:
        return None
    found = r.json().get("value", [])
    return found[0] if len(found) == 1 else None


def upload_to_onedrive(graph_token_fn, user_id, filename, data):
    token = graph_token_fn()
    if not token:
        raise RuntimeError("No Graph token available to upload the scan.")
    path = f"/users/{user_id}/drive/root:/Scans/{_safe_filename(filename)}:/content"
    r = requests.put(f"{GRAPH}{path}", headers={"Authorization": f"Bearer {token}", "Content-Type": "application/octet-stream"},
                     data=data, timeout=60)
    if r.status_code >= 300:
        raise RuntimeError(f"OneDrive upload failed: {r.status_code} {r.text[:300]}")
    return r.json()


def handle_message(graph_token_fn, recipient, raw_bytes, log=None):
    """Parses one received message and delivers its attachments. Returns a count delivered."""
    local_part = recipient.split("@", 1)[0].lower()
    user = resolve_user(graph_token_fn, local_part)
    if not user:
        (log or logging.warning)("scan: no user matches '%s'; dropping", local_part)
        return 0
    msg = email.message_from_bytes(raw_bytes)
    delivered = 0
    for part in msg.walk():
        if part.get_content_maintype() == "multipart" or not part.get_filename():
            continue
        data = part.get_payload(decode=True)
        if not data:
            continue
        name = part.get_filename() or f"scan-{datetime.datetime.now():%Y%m%d-%H%M%S}"
        upload_to_onedrive(graph_token_fn, user["id"], name, data)
        delivered += 1
    return delivered


def _read_line(conn):
    buf = b""
    while not buf.endswith(b"\r\n"):
        chunk = conn.recv(1)
        if not chunk:
            raise ConnectionError("client closed")
        buf += chunk
        if len(buf) > MAX_LINE_BYTES:
            raise ValueError("line too long")
    return buf[:-2]


def _serve_one(conn, on_message):
    conn.settimeout(30)
    try:
        conn.sendall(b"220 printdeploy scan receiver\r\n")
        recipients = []
        while True:
            line = _read_line(conn).decode("ascii", "replace")
            verb = line[:4].upper()
            if verb in ("HELO", "EHLO"):
                conn.sendall(b"250 OK\r\n")
            elif verb == "MAIL":
                conn.sendall(b"250 OK\r\n")
            elif verb == "RCPT":
                m = re.search(r"<([^>]+)>", line)
                if m:
                    recipients.append(m.group(1))
                conn.sendall(b"250 OK\r\n")
            elif verb == "DATA":
                conn.sendall(b"354 go ahead\r\n")
                body = b""
                while True:
                    chunk = _read_line(conn)
                    if chunk == b".":
                        break
                    body += chunk.removeprefix(b".") + b"\r\n"
                    if len(body) > MAX_MESSAGE_BYTES:
                        raise ValueError("message too large")
                for rcpt in recipients:
                    try:
                        on_message(rcpt, body)
                    except Exception:
                        logging.exception("scan: delivery failed for %s", rcpt)
                conn.sendall(b"250 OK: queued\r\n")
                recipients = []
            elif verb == "RSET":
                recipients = []
                conn.sendall(b"250 OK\r\n")
            elif verb in ("QUIT",):
                conn.sendall(b"221 bye\r\n")
                return
            else:
                conn.sendall(b"502 not implemented\r\n")
    except (ConnectionError, ValueError, TimeoutError, OSError):
        pass
    finally:
        conn.close()


def start(port, graph_token_fn, host="0.0.0.0"):
    """Starts the SMTP receiver in a background thread. Returns the listening socket (for tests)."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(20)

    def on_message(recipient, body):
        handle_message(graph_token_fn, recipient, body)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=_serve_one, args=(conn, on_message), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv
