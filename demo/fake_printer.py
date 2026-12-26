"""A stand-in network device: real SNMPv1 UDP, real raw/LPR TCP printing, and a tiny real HTTP
admin page behind HTTP Basic auth -- enough of a printer's network surface, over real sockets, to
exercise PrintDeploy's printer-facing features without any physical hardware. Not a general SNMP
agent or print server; just enough of one to drive this app's own client code honestly.
"""
import base64
import http.server
import socketserver
import threading

from app import query

ADMIN_PAGE = """<html><body>
<h1>{name} -- admin</h1>
<form action="/net/snmp" method="post">
<label>SNMP write community</label>
<input name="community" value="{community}">
<button>Save</button>
</form>
<p>Last job received: {last_job}</p>
</body></html>"""


class FakePrinter:
    """One simulated device. `web_login` is (user, password) for the admin page; `oids` seeds the
    SNMP values a real printer would answer with; `raw_port`/`lpr_port` enable those listeners."""

    def __init__(self, name, ip, web_login, oids=None, raw_port=9100, lpr_port=None):
        self.name, self.ip, self.web_login = name, ip, web_login
        oids = oids or {}
        self.oids = {query.OIDS["system"]: (0x04, oids.get("system", "Demo MFP 4000").encode()),
                    query.OIDS["description"]: (0x04, oids.get("description", "Demo MFP 4000 Printer").encode()),
                    query.OIDS["serial"]: (0x04, oids.get("serial", "DEMO-0001").encode()),
                    query.SNMP_FIELDS["contact"]: (0x04, b""), query.SNMP_FIELDS["location"]: (0x04, b"")}
        self.raw_port, self.lpr_port = raw_port, lpr_port
        self.last_job = None
        self.applied = {}  # whatever the web admin form has actually been POSTed, for the demo to show

    def start(self):
        self._snmp_thread()
        self._http_servers()
        if self.raw_port:
            self._tcp_sink(self.raw_port, "raw")
        if self.lpr_port:
            self._lpr_sink(self.lpr_port)

    # -- SNMP --------------------------------------------------------------
    def _snmp_thread(self):
        import socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((self.ip, 161))

        def serve():
            while True:
                try:
                    data, addr = sock.recvfrom(4096)
                except OSError:
                    return
                reply = self._snmp_reply(data)
                if reply:
                    sock.sendto(reply, addr)
        threading.Thread(target=serve, daemon=True).start()

    def _snmp_reply(self, data):
        try:
            body = query.read(data)[1]
            at = query.read(body)[2]
            _, community, at = query.read(body, at)
            tag, pdu_body, _ = query.read(body, at)
            at2 = query.read(pdu_body)[2]
            request_id = query.read(pdu_body)[1]
            at2 = query.read(pdu_body, at2)[2]  # error
            at2 = query.read(pdu_body, at2)[2]  # error index
            bindings = query.read(query.read(pdu_body, at2)[1])[1]
            oid_tag, oid_bytes, bat = query.read(bindings)
            val_tag, val_body, _ = query.read(bindings, bat)
            oid = self._decode_oid(oid_bytes)
        except (ValueError, IndexError):
            return None
        error = 0
        if tag == 0xA0:  # GET
            found = self.oids.get(oid)
            out_tag, out_val = found if found else (0x05, b"")
            if not found:
                error = 2  # noSuchName
        elif tag == 0xA3:  # SET
            if oid in self.oids:
                self.oids[oid] = (val_tag, val_body)
                out_tag, out_val = val_tag, val_body
            else:
                out_tag, out_val = 0x05, b""
                error = 2
        else:
            return None
        binding = query.tlv(0x30, query.tlv(0x06, oid_bytes) + query.tlv(out_tag, out_val))
        reply_pdu = query.tlv(0xA2, query.tlv(0x02, request_id) + query.tlv(0x02, bytes([error])) +
                              query.tlv(0x02, b"\x00") + query.tlv(0x30, binding))
        return query.tlv(0x30, query.tlv(0x02, b"\x00") + query.tlv(0x04, community) + reply_pdu)

    @staticmethod
    def _decode_oid(data):
        parts = [data[0] // 40, data[0] % 40]
        value = 0
        for b in data[1:]:
            value = (value << 7) | (b & 0x7F)
            if not b & 0x80:
                parts.append(value)
                value = 0
        return ".".join(str(p) for p in parts)

    # -- Web admin -----------------------------------------------------------
    def _http_servers(self):
        printer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def _auth_ok(self):
                got = self.headers.get("Authorization", "")
                want = "Basic " + base64.b64encode(f"{printer.web_login[0]}:{printer.web_login[1]}".encode()).decode()
                return got == want

            def _unauthorized(self):
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="printer"')
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                if not self._auth_ok():
                    return self._unauthorized()
                body = ADMIN_PAGE.format(name=printer.name, community=printer.applied.get("community", "private"),
                                         last_job=printer.last_job or "(none yet)").encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                if not self._auth_ok():
                    return self._unauthorized()
                length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(length).decode()
                for pair in raw.split("&"):
                    if "=" in pair:
                        k, v = pair.split("=", 1)
                        from urllib.parse import unquote_plus
                        printer.applied[unquote_plus(k)] = unquote_plus(v)
                body = b"Saved."
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class ReuseTCPServer(socketserver.TCPServer):
            allow_reuse_address = True

        for port in (80, 443):  # the console proxy tries https first, falls back to http on TLS failure
            srv = ReuseTCPServer((self.ip, port), Handler)
            threading.Thread(target=srv.serve_forever, daemon=True).start()

    # -- Raw / LPR printing --------------------------------------------------
    def _tcp_sink(self, port, label):
        import socket
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.ip, port))
        srv.listen(5)

        def serve():
            while True:
                conn, _ = srv.accept()
                with conn:
                    data = b""
                    conn.settimeout(3)
                    try:
                        while True:
                            chunk = conn.recv(65536)
                            if not chunk:
                                break
                            data += chunk
                    except OSError:
                        pass
                    self.last_job = f"{len(data)} bytes ({label})"
        threading.Thread(target=serve, daemon=True).start()

    def _lpr_sink(self, port):
        """Just enough RFC 1179 server to accept Send-LprPrint/send_lpr's handshake and record the job."""
        import socket
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.ip, port))
        srv.listen(5)

        def ack(conn):
            conn.sendall(b"\x00")

        class Buffered:
            """Reads in large chunks rather than one byte (or one exact-sized read) at a time --
            under heavy thread contention from the rest of this demo, many small recv() calls
            each need their own turn at the GIL, which can add up to real, timeout-busting
            latency. A real printer's TCP stack has no such problem; this is purely a quirk of
            everything running in one Python process for the demo."""

            def __init__(self, conn):
                self.conn, self.buf = conn, b""

            def _fill(self):
                chunk = self.conn.recv(65536)
                if not chunk:  # the peer closed the connection -- recv() returns b"" forever otherwise
                    raise ConnectionError("connection closed before the expected data arrived")
                self.buf += chunk

            def line(self):
                while b"\n" not in self.buf:
                    self._fill()
                line, self.buf = self.buf.split(b"\n", 1)
                return line + b"\n"

            def exact(self, n):
                while len(self.buf) < n:
                    self._fill()
                out, self.buf = self.buf[:n], self.buf[n:]
                return out

        def serve():
            while True:
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(5)
                    try:
                        r = Buffered(conn)
                        r.line()  # \x02<queue>\n -- receive a print job
                        ack(conn)
                        data_bytes = 0
                        for _ in range(2):  # the control file, then the data file
                            header = r.line()
                            kind, size = header[0], int(header[1:].split(b" ", 1)[0])
                            ack(conn)
                            r.exact(size + 1)  # the payload, plus its trailing \x00
                            ack(conn)
                            if kind == 0x03:
                                data_bytes = size
                        self.last_job = f"{data_bytes} bytes (lpr)"
                    except (OSError, ValueError, IndexError):
                        pass
        threading.Thread(target=serve, daemon=True).start()
