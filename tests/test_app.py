import base64, hashlib, io, json, os, shlex, shutil, socket, tempfile, threading, time, unittest, zipfile

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from app import console, creds, cups, discovery, installer, keys, monitor, package, publisher, query
from app.inf import printer_models
from app.main import create_app
from app.store import Invalid, Store

INF = '''[Version]
Signature="$Windows NT$"
Class=Printer
[Manufacturer]
%M% = Acme,NTamd64.10.0,NTarm64
[Acme.NTamd64.10.0]
%Label% = INSTALL, USBPRINT\\AcmeL1   ; comment
"Acme Laser 9" = INSTALL, USBPRINT\\AcmeX
[Acme.NTarm64]
"Arm Only" = INSTALL
[Strings]
M="Acme"
Label="Acme Label 100"
'''


def driver_zip(files=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in (files or {"d/acme.inf": INF, "d/acme.cat": "x", "d/acme.dll": "y"}).items():
            z.writestr(name, data)
    buf.seek(0)
    return buf


class Response:
    def __init__(self, data=None, status=200):
        self.data, self.status_code, self.headers = data, status, {}
        self.content, self.text = (b"x" if data is not None else b""), json.dumps(data)

    def json(self):
        return self.data


class FakeIntune:
    """Stands in for Graph and blob storage, and checks the upload really decrypts."""

    def __init__(self):
        self.calls, self.blocks, self.blob, self.apps, self.filters = [], {}, b"", {}, {}

    def request(self, method, url, json=None, params=None, **kw):
        path = url.removeprefix(publisher.GRAPH)
        self.calls.append((method, path, json))
        if path == "/groups":
            return Response({"value": [{"id": "g1"}]})
        if path == "/deviceManagement/assignmentFilters":
            if method == "POST":
                made = {"id": f"filt{len(self.filters) + 1}", **json}
                self.filters[made["id"]] = made
                return Response(made)
            found = list(self.filters.values())
            if params and "$filter" in params:
                found = [f for f in found if f"displayName eq '{f['displayName']}'" == params["$filter"]]
            return Response({"value": found})
        if path == "/organization/branding/localizations/0":
            return Response({"backgroundColor": "#336699"})
        if path.endswith("/mobileApps") and method == "POST":
            self.apps["app1"] = json
            return Response({"id": "app1"})
        if path.endswith("/contentVersions"):
            return Response({"id": "1"})
        if path.endswith("/files"):
            self.file = json
            return Response({"id": "f1"})
        if path.endswith("/commit"):
            self.check(json["fileEncryptionInfo"])
            self.state = "commitFileSuccess"
            return Response()
        if path.endswith("/files/f1"):
            state = getattr(self, "state", "azureStorageUriRequestSuccess")
            return Response({"uploadState": state, "azureStorageUri": "https://blob/x?sig=1"})
        if method == "GET":
            return Response({"id": "app1"})
        if method == "PATCH" or path.endswith("/assign"):
            self.__dict__.pop("state", None)
            return Response()
        raise AssertionError((method, path))

    def put(self, url, params=None, data=None, **kw):
        if params["comp"] == "block":
            self.blocks[params["blockid"]] = data
        else:
            self.blob = b"".join(self.blocks.values())
        return Response(status=201)

    def check(self, info):
        d = base64.b64decode
        mac, iv, cipher = self.blob[:32], self.blob[32:48], self.blob[48:]
        h = hmac.HMAC(d(info["macKey"]), hashes.SHA256())
        h.update(iv + cipher)
        h.verify(mac)
        dec = Cipher(algorithms.AES(d(info["encryptionKey"])), modes.CBC(iv)).decryptor()
        plain = dec.update(cipher) + dec.finalize()
        plain = plain[:-plain[-1]]
        assert hashlib.sha256(plain).digest() == d(info["fileDigest"])
        assert len(plain) == self.file["size"] and len(self.blob) == self.file["sizeEncrypted"]
        self.contents = zipfile.ZipFile(io.BytesIO(plain))


class Auth:
    def start(self, sid): return "/auth/callback"
    def finish(self, sid, args): return "admin@example.com"
    def token(self, sid): return "t"
    def app_token(self): return "app"
    def forget(self, sid): pass


class Tests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.intune = FakeIntune()
        self.app = create_app(self.dir, Auth(), "k", secure_cookies=False,
                              agent_url="https://pd.example", graph_factory=lambda t: publisher.Graph(t, self.intune, sleep=lambda s: None))
        self.web = self.app.test_client()
        self.store = Store(self.dir)
        installer.install(self.store, [])  # tests exercise steady-state behavior, past first run

    def sign_in(self):
        self.web.get("/auth/callback")
        with self.web.session_transaction() as s:
            return s["csrf"]

    def test_inf_x64_models_only(self):
        self.assertEqual(printer_models(INF.encode("utf-16")), ["Acme Label 100", "Acme Laser 9"])

    def test_bad_archives_rejected(self):
        for files in ({"../evil.inf": INF}, {"a.inf": INF}, {"readme.txt": "no"}):
            with self.assertRaises(Invalid):
                self.store.add_driver("d.zip", driver_zip(files))
        self.assertEqual(os.listdir(os.path.join(self.dir, "drivers")), [])

    def test_sign_in_and_csrf_required(self):
        self.assertEqual(self.web.get("/").status_code, 302)
        self.sign_in()
        self.assertEqual(self.web.post("/drivers", data={"csrf": "wrong"}).status_code, 400)

    def test_publish_then_update(self):
        csrf = self.sign_in()
        self.web.post("/drivers", data={"csrf": csrf, "driver": (driver_zip(), "acme.zip")})
        driver_id = next(iter(self.store.drivers()))
        form = {"csrf": csrf, "name": "Dock", "address": "10.1.2.3", "protocol": "raw", "port": "9100",
                "driver": f"{driver_id}|Acme Label 100", "groups": "SG-Dock", "intent": "required",
                "subnets": "10.1.0.0/16"}
        review = self.web.post("/printers/new", data=form, follow_redirects=True)
        self.assertIn(b"Printer - Dock (new)", review.data)
        pid = next(iter(self.store.printers()))
        self.publish(pid, csrf)
        config = json.loads(self.intune.contents.read("printer.json"))
        self.assertEqual(config["address"], "10.1.2.3")
        self.assertIn("Driver/d/acme.inf", self.intune.contents.namelist())
        self.assertEqual(len(self.intune.apps["app1"]["requirementRules"]), 1)

        self.web.post(f"/printers/{pid}", data={**form, "address": "10.1.2.9"})
        self.publish(pid, csrf)
        self.assertEqual(sum(m == "POST" and p.endswith("/mobileApps") for m, p, _ in self.intune.calls), 1)
        self.assertNotEqual(json.loads(self.intune.contents.read("printer.json"))["revision"], config["revision"])

    def test_presets_validated_and_baked_into_the_package(self):
        self.store.add_driver("acme.zip", driver_zip())
        driver_id = next(iter(self.store.drivers()))
        form = {"name": "Fiery", "address": "10.1.2.3", "protocol": "raw", "port": "9100",
                "driver": f"{driver_id}|Acme Label 100", "target_type": "all_devices", "intent": "required",
                "presets": "Draft|simplex|0|\nLetterhead|duplex|1|1"}
        printer = self.store.validate(form)
        self.assertEqual(printer["presets"], [
            {"name": "Draft", "duplex": "OneSided", "color": False, "collate": None},
            {"name": "Letterhead", "duplex": "TwoSidedLongEdge", "color": True, "collate": True}])
        with self.assertRaises(Invalid):
            self.store.validate({**form, "presets": "Draft|simplex|0|\nDraft|duplex|1|1"})  # duplicate name
        with self.assertRaises(Invalid):
            self.store.validate({**form, "presets": "Draft|sideways||"})  # bad duplex
        config = package.device_config(printer)
        self.assertEqual(config["presets"][0]["name"], "Draft")
        self.assertEqual(config["presets"][1]["duplex"], "TwoSidedLongEdge")

    def test_companion_app_uploaded_and_published_alongside_its_printer(self):
        csrf = self.sign_in()
        self.web.post("/drivers", data={"csrf": csrf, "driver": (driver_zip(), "acme.zip")})
        driver_id = next(iter(self.store.drivers()))
        with self.assertRaises(Invalid):
            self.store.add_companion("tool.zip", driver_zip({"d/acme.inf": INF}), "Tool", "missing.exe",
                                     "setup.exe /S", "setup.exe /x", r"C:\Program Files\Tool\tool.exe")
        companion_id = self.store.add_companion(
            "tool.zip", driver_zip({"setup.exe": "x"}), "Status Tool", "setup.exe",
            "setup.exe /S", "setup.exe /uninstall /S", r"C:\Program Files\Tool\tool.exe")
        self.assertEqual(self.store.companions()[companion_id]["name"], "Status Tool")

        form = {"csrf": csrf, "name": "Dock", "address": "10.1.2.3", "protocol": "raw", "port": "9100",
                "driver": f"{driver_id}|Acme Label 100", "target_type": "all_devices", "intent": "required",
                "companion_id": companion_id}
        self.web.post("/printers/new", data=form)
        pid = next(iter(self.store.printers()))
        self.publish(pid, csrf)

        created = [c[2] for c in self.intune.calls if c[0] == "POST" and c[1].endswith("/mobileApps")]
        self.assertEqual({a["displayName"] for a in created}, {"Printer - Dock", "Companion - Status Tool"})
        companion_body = next(a for a in created if a["displayName"] == "Companion - Status Tool")
        self.assertEqual(companion_body["installCommandLine"], "setup.exe /S")
        self.assertEqual(companion_body["detectionRules"][0]["fileOrFolderName"], "tool.exe")
        self.assertIsNotNone(self.store.companions()[companion_id]["app_id"])

    def publish(self, pid, csrf):
        self.web.post(f"/printers/{pid}/publish", data={"csrf": csrf})
        for _ in range(200):
            page = self.web.get("/").data
            if b"http-equiv" not in page:
                break
            time.sleep(0.05)
        self.assertTrue(self.store.printers()[pid]["published"], page.decode())

    def test_snmp_query(self):
        def agent(s):
            data, who = s.recvfrom(4096)
            oid = query.tlv(0x06, query.encode_oid(query.OIDS["description"]))
            binding = query.tlv(0x30, query.tlv(0x30, oid + query.tlv(0x04, b"Acme Label 100" * 12)))
            zero = query.tlv(0x02, b"\x00")
            pdu = query.tlv(0xA2, query.tlv(0x02, b"\x01") + zero + zero + binding)
            s.sendto(query.tlv(0x30, zero + query.tlv(0x04, b"public") + pdu), who)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            threading.Thread(target=agent, args=(s,), daemon=True).start()
            value = query.snmp_get("127.0.0.1", query.OIDS["description"], port=s.getsockname()[1])
        self.assertEqual(value, "Acme Label 100" * 12)

    def test_csv_import(self):
        self.store.add_driver("acme.zip", driver_zip())
        csv = "name,address,model,groups\nA,10.0.0.1,Acme Label 100,G1;G2\nB,bad address,Acme Label 100,\nC,10.0.0.3,Nope,\n"
        saved, problems = self.store.import_csv(csv)
        self.assertEqual((saved, len(problems)), (1, 2))
        self.assertEqual(next(iter(self.store.printers().values()))["groups"], ["G1", "G2"])
        self.assertEqual(self.store.import_csv(csv)[0], 1)
        self.assertEqual(len(self.store.printers()), 1)

    def test_discovery(self):
        token = discovery.settings(self.store)["token"]
        auth = {"Authorization": f"Bearer {token}"}
        self.assertEqual(self.web.get("/api/agent/config").status_code, 401)
        self.assertFalse(self.web.get("/api/agent/config", headers=auth).json["enabled"])
        report = {"device": "PC1", "installed": [{"name": "<script>x</script>"}], "found": [
            {"address": "10.1.1.9", "ports": [9100, 22], "model": "Acme"}, {"address": "8.8.8.8"}]}
        self.assertEqual(self.web.post("/api/agent/report", json=report, headers=auth).status_code, 403)
        csrf = self.sign_in()
        self.web.post("/discovery", data={"csrf": csrf, "enabled": "on", "scan": "on", "interval_hours": "12",
                                          "community": "public", "groups": "Scanners"})
        self.assertEqual(self.web.post("/api/agent/report", json=report, headers=auth).status_code, 204)
        found, _ = discovery.view(self.store)
        self.assertEqual([(f["address"], f["ports"]) for f in found], [("10.1.1.9", [9100])])
        self.assertNotIn(b"<script>x", self.web.get("/discovery").data)
        self.web.post("/discovery/publish", data={"csrf": csrf})
        for _ in range(200):
            if b"http-equiv" not in self.web.get("/discovery").data:
                break
            time.sleep(0.05)
        self.assertEqual(discovery.settings(self.store)["app_id"], "app1")
        self.assertEqual(json.loads(self.intune.contents.read("config.json"))["token"], token)

    def test_api_keys_scopes_and_bulk(self):
        self.store.add_driver("acme.zip", driver_zip())
        head = lambda *s: {"Authorization": "Bearer " + keys.create(self.store, "k", list(s), 30)}
        self.assertEqual(self.web.get("/api/v1/printers").status_code, 401)
        read, write = head("printers:read"), head("printers:read", "printers:write", "publish")
        body = {"printers": [{"name": f"P{i}", "address": f"print{i}.corp.example", "model": "Acme Label 100",
                              "groups": ["G"]} for i in range(3)] + [{"name": "bad"}]}
        self.assertEqual(self.web.post("/api/v1/printers/bulk", json=body, headers=read).status_code, 403)
        result = self.web.post("/api/v1/printers/bulk", json=body, headers=write).json
        self.assertEqual((len(result["saved"]), len(result["errors"])), (3, 1))
        pid = result["saved"][0]
        changed = self.web.patch(f"/api/v1/printers/{pid}", json={"port": 9101}, headers=write).json
        self.assertEqual((changed["port"], changed["groups"]), (9101, ["G"]))
        refused = self.web.post("/api/v1/publish", json={"ids": [pid]}, headers=write)
        self.assertEqual(refused.status_code, 403)  # off unless the operator enables it
        self.assertNotIn(b"pdk_", json.dumps(self.store._read("keys.json")).encode())
        spec = self.web.get("/api/v1/openapi.json").json
        self.assertIn("patch", spec["paths"]["/printers/{id}"])

    def test_group_management(self):
        gid, uid = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
        other = "33333333-3333-3333-3333-333333333333"
        made, members = {}, []

        class Directory:
            def request(_, method, url, json=None, params=None, **kw):
                path = url.removeprefix(publisher.GRAPH)
                sec = {"securityEnabled": True, "groupTypes": []}
                if method == "POST" and path == "/groups":
                    made.update(json, id=gid)
                    return Response(made)
                if path == "/groups":
                    exists = "startswith" in params["$filter"]
                    return Response({"value": [{**sec, **made}] if exists and made else []})
                if path == f"/groups/{gid}":
                    return Response({**sec, **made})
                if path == f"/groups/{other}":
                    return Response({**sec, "id": other, "displayName": "Global Admins"})
                if path == f"/groups/{gid}/members":
                    return Response({"value": [{"id": i, "userPrincipalName": "a@x"} for i in members]})
                if path == "/users":
                    return Response({"value": [{"id": uid}]})
                if path.endswith("/members/$ref"):
                    members.append(json["@odata.id"].rsplit("/", 1)[1])
                    return Response()
                if method == "DELETE":
                    members.remove(uid)
                    return Response()
                raise AssertionError((method, path))

        self.app = create_app(self.dir, Auth(), "k", secure_cookies=False,
                              graph_factory=lambda t: publisher.Graph(t, Directory()))
        self.web = self.app.test_client()
        csrf = self.sign_in()
        self.web.post("/groups", data={"csrf": csrf, "name": "Dock"})
        self.assertEqual(made["displayName"], "SG-Print-Dock")
        self.web.post(f"/groups/{gid}/add", data={"csrf": csrf, "kind": "user", "names": "a@x"})
        self.assertEqual(members, [uid])
        self.assertIn(b"a@x", self.web.get(f"/groups/{gid}").data)
        self.web.post(f"/groups/{gid}/remove", data={"csrf": csrf, "member": uid})
        self.assertEqual(members, [])
        refused = self.web.post(f"/groups/{other}/add", data={"csrf": csrf, "kind": "user", "names": "a@x"},
                                follow_redirects=True)
        self.assertIn(b"only manages", refused.data)
        self.assertEqual(members, [])

        self.store.add_driver("acme.zip", driver_zip())
        printer = self.store.validate({"name": "Dock", "address": "10.0.0.9", "protocol": "raw", "port": "9100",
                                       "intent": "required", "target_type": "all_devices",
                                       "driver": f"{next(iter(self.store.drivers()))}|Acme Label 100"})
        self.store.save_printer(printer)
        self.web.post(f"/groups/{gid}/printers", data={"csrf": csrf, "printer": printer["id"]})
        self.assertEqual(self.store.printers()[printer["id"]]["groups"], ["SG-Print-Dock"])

    def test_alerts_once_per_change(self):
        self.store.save_printer({"id": "p", "name": "Dock"})
        states = iter([(True, [50]), (True, [5]), (True, [4]), (False, []), (True, [4])])
        sent = []
        for _ in range(5):
            online, supplies = next(states)
            monitor.run_once(self.store, sent.append, 10,
                             lambda p: {"online": online, "supplies": supplies})
        self.assertEqual(sent, ["Dock is low on supplies (5%).", "Dock is offline.", "Dock is back online."])

    def test_usage_and_cups(self):
        csrf = self.sign_in()
        self.web.post("/discovery", data={"csrf": csrf, "enabled": "on", "usage": "on", "scan": "on",
                                          "interval_hours": "1", "community": "public", "scanners": "SRV1"})
        auth = {"Authorization": f"Bearer {discovery.settings(self.store)['token']}"}
        self.assertFalse(self.web.get("/api/agent/config?device=PC1", headers=auth).json["scan"])
        self.assertTrue(self.web.get("/api/agent/config?device=srv1", headers=auth).json["scan"])
        self.web.post("/api/agent/report", headers=auth, json={"device": "PC1", "usage": [
            {"user": "=cmd()", "printer": "Dock", "pages": 3, "time": "t"}, {"pages": -1}]})
        out = self.web.get("/usage.csv").data.decode()
        self.assertIn("'=cmd(),PC1,Dock,3", out)
        self.assertEqual(len(out.strip().splitlines()), 2)
        text = cups.script({"id": "abcdefgh", "name": "Dock; rm -rf /", "address": "10.0.0.1", "port": 9100,
                            "protocol": "raw", "intent": "required", "queue": ""})
        self.assertEqual(shlex.split(text.splitlines()[2])[:5], ["lpadmin", "-p", "Dock_rm_-rf", "-D", "Dock; rm -rf /"])

    def test_vault_roundtrip_and_disabled(self):
        import os
        os.environ.pop("VAULT_KEY", None)
        with self.assertRaises(creds.VaultDisabled):
            creds.save(self.store, "p1", "admin", "secret")
        from cryptography.fernet import Fernet
        os.environ["VAULT_KEY"] = Fernet.generate_key().decode()
        try:
            creds.save(self.store, "p1", "admin", "secret")
            self.assertEqual(creds.read(self.store, "p1"), ("admin", "secret"))
            self.assertTrue(creds.has_saved(self.store, "p1"))
            dumped = json.dumps(self.store._read("vault.json"))
            self.assertNotIn("secret", dumped)
            creds.forget(self.store, "p1")
            self.assertIsNone(creds.read(self.store, "p1"))
        finally:
            del os.environ["VAULT_KEY"]

    def test_default_cred_check_capped_and_rate_limited(self):
        printer = {"id": "p1", "name": "Dock", "address": "10.0.0.1"}
        with self.assertRaises(creds.Invalid):
            creds.check_default(self.store, printer, allowed=False)
        tried = []
        def attempt(address, user, password, timeout):
            tried.append((user, password))
            return (user, password) == creds.DEFAULT_CREDS[2]
        found = creds.check_default(self.store, printer, allowed=True, delay=0, attempt=attempt)
        self.assertEqual(found, creds.DEFAULT_CREDS[2])
        self.assertEqual(tried, creds.DEFAULT_CREDS[:3])  # stopped at the first hit
        self.assertTrue(creds.finding(self.store, "p1")["vulnerable"])
        with self.assertRaises(creds.Invalid):
            creds.check_default(self.store, printer, allowed=True, attempt=attempt)  # too soon again

    def test_console_proxy_targets_only_the_printers_own_address(self):
        calls = []
        class FakeRequests:
            def request(_, method, url, **kw):
                calls.append((method, url, kw.get("auth")))
                class R:
                    content, status_code, headers = b"<html>printer</html>", 200, {"Content-Type": "text/html"}
                return R()
        console.requests = FakeRequests()
        body, status, headers = console.proxy({"address": "10.0.0.9"}, ("admin", "x"), "status",
                                               "GET", b"", [("Cookie", "evil=1"), ("X-A", "1")], b"")
        self.assertEqual((status, body), (200, b"<html>printer</html>"))
        self.assertEqual(calls[0][1], "https://10.0.0.9/status")
        self.assertEqual(calls[0][2], ("admin", "x"))
        self.assertNotIn("Cookie", dict(calls[0][2:] or []))  # cookie header is stripped, not forwarded

    def test_bulk_snmp_set(self):
        from app import query
        calls = []
        def fake_set(host, oid, value, community="private", **kw):
            calls.append((host, oid, value, community))
            if host == "bad.example":
                raise ValueError("rejected")
        orig = query.snmp_set
        query.snmp_set = fake_set
        try:
            with self.assertRaises(query.Invalid):
                query.bulk_set({}, [], "contact", "v", "private")
            with self.assertRaises(query.Invalid):
                query.bulk_set({}, ["p1"], "not-a-field", "v", "private")
            printers = {"p1": {"name": "Good", "address": "good.example"},
                       "p2": {"name": "Bad", "address": "bad.example"}}
            res = query.bulk_set(printers, ["p1", "p2", "missing"], "location", "HQ", "private")
            self.assertEqual(res, {"Good": True, "Bad": False})
            self.assertEqual(calls, [("good.example", query.SNMP_FIELDS["location"], "HQ", "private"),
                                     ("bad.example", query.SNMP_FIELDS["location"], "HQ", "private")])
        finally:
            query.snmp_set = orig

    def test_api_cred_check_never_returns_password(self):
        self.app = create_app(self.dir, Auth(), "k", secure_cookies=False, allow_cred_check=True,
                              graph_factory=lambda t: publisher.Graph(t, self.intune, sleep=lambda s: None))
        self.web = self.app.test_client()
        self.store.add_driver("acme.zip", driver_zip())
        d = next(iter(self.store.drivers()))
        p = self.store.validate({"name": "D", "address": "10.0.0.5", "protocol": "raw", "port": "9100",
                                 "intent": "required", "target_type": "all_devices", "driver": f"{d}|Acme Label 100"})
        self.store.save_printer(p)
        key = keys.create(self.store, "k", ["security:audit"], 1)
        import app.creds as cmod
        orig_creds, orig_login = cmod.DEFAULT_CREDS, cmod._try_login
        cmod.DEFAULT_CREDS = [("admin", "supersecretpw")]
        cmod._try_login = lambda *a, **k: True
        try:
            r = self.web.post(f"/api/v1/printers/{p['id']}/check-default-creds",
                              headers={"Authorization": f"Bearer {key}"})
            self.assertEqual(r.json, {"vulnerable": True})
            self.assertNotIn(b"supersecretpw", r.data)
        finally:
            cmod.DEFAULT_CREDS, cmod._try_login = orig_creds, orig_login

    def test_targets_group_all_devices_and_filter(self):
        from app import targets
        calls = []
        class Directory:
            def group_ids(_, names):
                return [f"g-{n}" for n in names]
            def call(_, method, path, body=None, params=None, missing_ok=False):
                calls.append((method, path, params))
                if path == targets.FILTER_BASE and method == "GET":
                    all_filters = [{"id": "filt1", "displayName": "Zebras", "platform": "windows10AndLater",
                                    "rule": "(device.model -eq \"ZT411\")"}]
                    if "$filter" not in (params or {}):
                        return {"value": all_filters}
                    return {"value": [f for f in all_filters if f"displayName eq '{f['displayName']}'" == params["$filter"]]}
                if path == targets.FILTER_BASE and method == "POST":
                    return {"id": "new1", "displayName": body["displayName"]}
                raise AssertionError((method, path))
        graph = Directory()
        self.assertEqual(targets.resolve(graph, {"type": "all_devices"}),
                         [{"@odata.type": "#microsoft.graph.allDevicesAssignmentTarget"}])
        self.assertEqual(targets.resolve(graph, {"type": "group", "groups": ["A", "B"]}),
                         [{"@odata.type": "#microsoft.graph.groupAssignmentTarget", "groupId": "g-A"},
                          {"@odata.type": "#microsoft.graph.groupAssignmentTarget", "groupId": "g-B"}])
        filtered = targets.resolve(graph, {"type": "group", "groups": ["A"], "filter": "Zebras", "filter_mode": "exclude"})
        self.assertEqual(filtered, [{"@odata.type": "#microsoft.graph.groupAssignmentTarget", "groupId": "g-A",
                                     "deviceAndAppManagementAssignmentFilterId": "filt1",
                                     "deviceAndAppManagementAssignmentFilterType": "exclude"}])
        with self.assertRaises(discovery.Invalid):
            targets.resolve(graph, {"type": "group", "groups": []})
        with self.assertRaises(discovery.Invalid):
            targets.resolve(graph, {"type": "group", "groups": ["A"], "filter": "No Such Filter"})
        self.assertEqual(targets.list_filters(graph)[0]["displayName"], "Zebras")
        made = targets.create_filter(graph, "New", '(device.model -eq "X")')
        self.assertEqual(made["displayName"], "New")
        with self.assertRaises(discovery.Invalid):
            targets.create_filter(graph, "", "")
        with self.assertRaises(discovery.Invalid):
            targets.create_filter(graph, "ok", "  ")

    def test_publish_to_all_devices(self):
        self.store.add_driver("acme.zip", driver_zip())
        d = next(iter(self.store.drivers()))
        p = self.store.validate({"name": "Hall", "address": "10.0.0.20", "protocol": "raw", "port": "9100",
                                 "intent": "required", "target_type": "all_devices", "driver": f"{d}|Acme Label 100"})
        self.store.save_printer(p)
        csrf = self.sign_in()
        self.publish(p["id"], csrf)
        target = self.intune.calls[-1][2]["mobileAppAssignments"][0]["target"]
        self.assertEqual(target, {"@odata.type": "#microsoft.graph.allDevicesAssignmentTarget"})

    def test_theme_fetches_once_then_caches(self):
        from app import theme
        theme._cache.clear()
        calls = []
        class Branding:
            def call(_, method, path, params=None, missing_ok=False):
                calls.append(path)
                return {"backgroundColor": "#112233", "squareLogoRelativeUrl": "logo.png"}
            def get_binary(_, path):
                calls.append(path)
                return b"\x89PNGfakebytes"
        color, logo = theme.current(lambda t: Branding(), lambda: "tok")
        self.assertEqual(color, "#112233")
        self.assertTrue(logo.startswith("data:image/png;base64,"))
        n = len(calls)
        color2, logo2 = theme.current(lambda t: (_ for _ in ()).throw(AssertionError("should be cached")), lambda: "tok")
        self.assertEqual((color2, logo2, len(calls)), (color, logo, n))  # no new Graph calls

    def test_theme_falls_back_on_bad_color_or_no_token(self):
        from app import theme
        theme._cache.clear()
        class BadColor:
            def call(_, method, path, params=None, missing_ok=False):
                return {"backgroundColor": "not-a-color"}
            def get_binary(_, path):
                return None
        self.assertEqual(theme.current(lambda t: BadColor(), lambda: "tok")[0], theme.DEFAULT["color"])
        theme._cache.clear()
        self.assertEqual(theme.current(lambda t: (_ for _ in ()).throw(AssertionError()), lambda: None),
                         (theme.DEFAULT["color"], None))

    def test_page_reflects_brand_color(self):
        from app import theme
        theme._cache.clear()
        theme._cache["v"] = {"at": __import__("time").time(), "color": "#abcdef", "logo_uri": None}
        self.sign_in()
        self.assertIn(b"#abcdef", self.web.get("/").data)

    def test_wizard_quick_setup(self):
        self.store.add_driver("acme.zip", driver_zip())
        d = next(iter(self.store.drivers()))
        csrf = self.sign_in()
        self.assertEqual(self.web.get("/setup").status_code, 200)
        add = self.web.post("/setup", data={"csrf": csrf, "name": "A", "address": "10.0.0.1",
                                            "driver": f"{d}|Acme Label 100", "target_type": "all_devices",
                                            "group": "", "add_row": "1"})
        self.assertIn(b"2 of 5", add.data)
        finish = self.web.post("/setup", data={"csrf": csrf, "name": ["A", "B"], "address": ["10.0.0.1", "10.0.0.2"],
                                               "driver": [f"{d}|Acme Label 100", f"{d}|Acme Label 100"],
                                               "target_type": "all_devices", "group": "", "finish": "1"},
                               follow_redirects=True)
        self.assertIn(b"Publishing 2 printer", finish.data)
        self.assertEqual(len(self.store.printers()), 2)
        for pid in self.store.printers():
            self.publish(pid, csrf)  # wait for the background threads before teardown deletes the store

    def test_groups_page_shows_and_creates_filters(self):
        csrf = self.sign_in()
        page = self.web.get("/groups")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"No filters yet.", page.data)
        created = self.web.post("/filters", data={"csrf": csrf, "name": "Zebras",
                                                   "rule": '(device.model -eq "ZT411")'}, follow_redirects=True)
        self.assertIn(b"Zebras", created.data)
        edit_page = self.web.get("/printers/new")
        self.assertIn(b"Zebras", edit_page.data)
        self.assertIn(b"All devices", edit_page.data)

    def test_relay_queue_mechanics(self):
        from app import relay
        job_id = relay.enqueue(self.store, "PC1", "tcp_check", {"address": "10.0.0.1", "port": 9100})
        self.assertIsNone(relay.claim(self.store, "OTHER-PC"))
        job = relay.claim(self.store, "PC1")
        self.assertEqual((job["id"], job["op"]), (job_id, "tcp_check"))
        self.assertIsNone(relay.claim(self.store, "PC1"))  # already claimed, not pending anymore
        relay.complete(self.store, job_id, result=True)
        self.assertEqual(relay.wait(self.store, job_id, timeout=1, sleep=lambda s: None), "True")
        with self.assertRaises(discovery.Invalid):
            relay.wait(self.store, "no-such-job", timeout=1, sleep=lambda s: None)
        with self.assertRaises(discovery.Invalid):
            relay.enqueue(self.store, "PC1", "not_a_real_op", {})

    def test_relay_wait_times_out_and_surfaces_agent_errors(self):
        from app import relay
        ticks = []
        job_id = relay.enqueue(self.store, "PC1", "snmp_get", {"address": "10.0.0.1", "oid": "1.1", "community": "public"})
        with self.assertRaises(discovery.Invalid):
            relay.wait(self.store, job_id, timeout=0.05, poll=0.01, sleep=ticks.append)
        self.assertTrue(ticks)
        job_id2 = relay.enqueue(self.store, "PC1", "snmp_get", {"address": "10.0.0.1", "oid": "1.1", "community": "public"})
        relay.complete(self.store, job_id2, error="unreachable")
        with self.assertRaises(discovery.Invalid):
            relay.wait(self.store, job_id2, timeout=1, sleep=lambda s: None)

    def test_relay_api_end_to_end_through_the_agent_routes(self):
        discovery.save(self.store, enabled=True, groups=["G"])
        auth = {"Authorization": f"Bearer {discovery.settings(self.store)['token']}"}
        self.store.add_driver("acme.zip", driver_zip())
        d = next(iter(self.store.drivers()))
        printer = self.store.validate({"name": "Remote", "address": "10.9.9.9", "protocol": "raw", "port": "9100",
                                       "intent": "required", "target_type": "all_devices", "relay_via": "SITE-PC",
                                       "driver": f"{d}|Acme Label 100"})
        self.store.save_printer(printer)

        import threading
        result = {}
        csrf = self.sign_in()
        def do_query():
            return self.web.post(f"/printers/{printer['id']}/query", data={"csrf": csrf}, follow_redirects=True)
        t = threading.Thread(target=lambda: result.update(response=do_query()))
        t.start()
        job = None
        for _ in range(50):
            job = self.web.get("/api/agent/relay/claim?device=SITE-PC", headers=auth).json
            if job.get("id"):
                break
            time.sleep(0.05)
        self.assertEqual(job["op"], "tcp_check")
        self.web.post(f"/api/agent/relay/{job['id']}/complete", headers=auth, json={"result": True})
        job2 = None
        for _ in range(50):
            job2 = self.web.get("/api/agent/relay/claim?device=SITE-PC", headers=auth).json
            if job2.get("id"):
                break
            time.sleep(0.05)
        self.assertEqual(job2["op"], "snmp_get")
        self.web.post(f"/api/agent/relay/{job2['id']}/complete", headers=auth, json={"result": "HP LaserJet"})
        t.join(timeout=5)
        self.assertIn(b"via SITE-PC", result["response"].data)
        self.assertIn(b"HP LaserJet", result["response"].data)

    def test_printjob_raw_and_lpr_over_real_sockets(self):
        from app import printjob
        received = {}
        raw_done, lpr_done = threading.Event(), threading.Event()

        def raw_server(srv):
            conn, _ = srv.accept()
            received["raw"] = conn.recv(4096)
            conn.close()
            raw_done.set()

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0)); srv.listen(1)
            threading.Thread(target=raw_server, args=(srv,), daemon=True).start()
            printjob.send_raw("127.0.0.1", srv.getsockname()[1], b"%PDF-fake-bytes")
            self.assertTrue(raw_done.wait(timeout=5))
        self.assertEqual(received["raw"], b"%PDF-fake-bytes")

        def lpr_server(srv):
            conn, _ = srv.accept()
            chunks = []
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                conn.sendall(b"\x00")
            received["lpr"] = b"".join(chunks)
            conn.close()
            lpr_done.set()

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 515)); srv.listen(1)
            threading.Thread(target=lpr_server, args=(srv,), daemon=True).start()
            printjob.send_lpr("127.0.0.1", "lp", b"hello world", job_name="j1")
            self.assertTrue(lpr_done.wait(timeout=5))
        self.assertIn(b"lp\n", received["lpr"])
        self.assertIn(b"hello world", received["lpr"])
        self.assertIn(b"Jj1", received["lpr"])

    def test_print_job_api_direct_and_relayed(self):
        self.store.add_driver("acme.zip", driver_zip())
        d = next(iter(self.store.drivers()))
        direct = self.store.validate({"name": "Direct", "address": "127.0.0.1", "protocol": "raw", "port": "9100",
                                      "intent": "required", "target_type": "all_devices", "driver": f"{d}|Acme Label 100"})
        self.store.save_printer(direct)
        key = keys.create(self.store, "printer", ["print:submit"], 1)
        import base64
        bad = self.web.post(f"/api/v1/printers/{direct['id']}/print", headers={"Authorization": f"Bearer {key}"},
                            json={"data_b64": "not base64 !!"})
        self.assertEqual(bad.status_code, 400)

        relayed = self.store.validate({"name": "Relayed", "address": "10.9.9.9", "protocol": "raw", "port": "9100",
                                       "intent": "required", "target_type": "all_devices", "relay_via": "SITE-PC",
                                       "driver": f"{d}|Acme Label 100"})
        self.store.save_printer(relayed)
        discovery.save(self.store, enabled=True, groups=["G"])
        auth = {"Authorization": f"Bearer {discovery.settings(self.store)['token']}"}

        def do_print():
            return self.web.post(f"/api/v1/printers/{relayed['id']}/print", headers={"Authorization": f"Bearer {key}"},
                                 json={"data_b64": base64.b64encode(b"job-bytes").decode(), "filename": "doc.pdf"})
        result = {}
        t = threading.Thread(target=lambda: result.update(r=do_print()))
        t.start()
        job = None
        for _ in range(50):
            job = self.web.get("/api/agent/relay/claim?device=SITE-PC", headers=auth).json
            if job.get("id"):
                break
            time.sleep(0.05)
        self.assertEqual(job["op"], "raw_print")
        self.assertEqual(base64.b64decode(job["args"]["data_b64"]), b"job-bytes")
        self.web.post(f"/api/agent/relay/{job['id']}/complete", headers=auth, json={"result": True})
        t.join(timeout=5)
        self.assertTrue(result["r"].json["submitted"])

    def test_scan_manager_smtp_to_onedrive(self):
        from app import scanmanager
        from email.mime.multipart import MIMEMultipart
        from email.mime.application import MIMEApplication

        calls = {"get": [], "put": []}

        class FakeResp:
            def __init__(self, status, data):
                self.status_code, self._data = status, data
            def json(self):
                return self._data
            @property
            def text(self):
                return str(self._data)

        def fake_get(url, params=None, headers=None, timeout=None):
            calls["get"].append(params)
            return FakeResp(200, {"value": [{"id": "user-1", "displayName": "J Smith"}]})

        def fake_put(url, headers=None, data=None, timeout=None):
            calls["put"].append((url, data))
            return FakeResp(201, {"id": "item-1"})

        orig_get, orig_put = scanmanager.requests.get, scanmanager.requests.put
        scanmanager.requests.get, scanmanager.requests.put = fake_get, fake_put
        srv = None
        try:
            srv = scanmanager.start(0, lambda: "app-token", host="127.0.0.1")
            port = srv.getsockname()[1]

            msg = MIMEMultipart()
            part = MIMEApplication(b"%PDF-scanned-bytes", Name="page1.pdf")
            part["Content-Disposition"] = 'attachment; filename="page1.pdf"'
            msg.attach(part)
            raw = msg.as_bytes().replace(b"\n", b"\r\n")

            with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
                f = c.makefile("rwb")
                self.assertTrue(f.readline().startswith(b"220"))
                c.sendall(b"EHLO me\r\n"); self.assertTrue(f.readline().startswith(b"250"))
                c.sendall(b"MAIL FROM:<mfp@printer.local>\r\n"); self.assertTrue(f.readline().startswith(b"250"))
                c.sendall(b"RCPT TO:<jsmith@scans.local>\r\n"); self.assertTrue(f.readline().startswith(b"250"))
                c.sendall(b"DATA\r\n"); self.assertTrue(f.readline().startswith(b"354"))
                for line in raw.split(b"\r\n"):
                    c.sendall((b"." + line if line.startswith(b".") else line) + b"\r\n")
                c.sendall(b".\r\n")
                self.assertTrue(f.readline().startswith(b"250"))
                c.sendall(b"QUIT\r\n"); self.assertTrue(f.readline().startswith(b"221"))
            for _ in range(50):
                if calls["put"]:
                    break
                time.sleep(0.05)
        finally:
            scanmanager.requests.get, scanmanager.requests.put = orig_get, orig_put
            if srv:
                srv.close()

        self.assertEqual(calls["get"][0]["$filter"], "mailNickname eq 'jsmith'")
        self.assertIn("/users/user-1/drive/root:/Scans/page1.pdf:/content", calls["put"][0][0])
        self.assertEqual(calls["put"][0][1], b"%PDF-scanned-bytes")

    def test_scan_manager_unmatched_recipient_is_dropped(self):
        from app import scanmanager
        orig_get = scanmanager.requests.get
        scanmanager.requests.get = lambda *a, **k: type("R", (), {"status_code": 200, "json": lambda self: {"value": []}})()
        try:
            delivered = scanmanager.handle_message(lambda: "tok", "nobody@scans.local", b"Subject: x\r\n\r\nbody", log=lambda *a, **k: None)
        finally:
            scanmanager.requests.get = orig_get
        self.assertEqual(delivered, 0)

    def test_forms_extracts_inputs_options_and_strips_scripts(self):
        from app.forms import extract_forms
        html = ('<script>evil()</script><form action="snmp" method="post">'
               '<input name="community" value="public">'
               '<select name="enabled"><option value="1">On</option><option value="0">Off</option></select>'
               '</form>')
        forms = extract_forms(html, "https://10.0.0.5/net/")
        self.assertEqual(forms[0]["action"], "https://10.0.0.5/net/snmp")
        self.assertEqual(forms[0]["fields"][0], {"name": "community", "type": "text", "value": "public"})
        self.assertEqual([o["value"] for o in forms[0]["fields"][1]["options"]], ["1", "0"])

    def _fake_printer_server(self, pages):
        """A tiny real HTTP server standing in for a printer's web UI, serving `pages` by path."""
        import http.server
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                body = pages.get(self.path, "<html></html>").encode()
                self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
                self.wfile.write(body)
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                pages.setdefault("_posts", []).append((self.path, self.rfile.read(length).decode()))
                self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers()
                self.wfile.write(b"OK")
        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        return srv

    def test_ai_onboard_proposes_without_ever_submitting(self):
        from app import ai_onboard
        pages = {"/": '<form action="/net/snmp" method="post"><input name="community" value="public"></form>'}
        srv = self._fake_printer_server(pages)
        address = f"127.0.0.1:{srv.server_port}"
        calls = []

        def fake_llm(api_key, messages, model=None):
            calls.append(messages)
            return "PROPOSE 0 community=printdeploy1"

        def fetch_fn(url):
            import urllib.request
            return urllib.request.urlopen(url.replace("https://", "http://"), timeout=5).read().decode()

        result = ai_onboard.run(address, fetch_fn, "set the snmp community", "fake-key", llm_call=fake_llm)
        self.assertEqual(result["proposal"]["fields"]["community"], "printdeploy1")
        self.assertEqual(result["proposal"]["action"], f"https://{address}/net/snmp")
        self.assertNotIn("_posts", pages)  # the printer was never actually written to
        self.assertEqual(len(calls), 1)

    def test_ai_onboard_follows_a_fetch_then_proposes(self):
        from app import ai_onboard
        pages = {"/": "<html>no forms here</html>",
                "/net/": '<form action="/net/snmp" method="post"><input name="community" value="public"></form>'}
        srv = self._fake_printer_server(pages)
        address = f"127.0.0.1:{srv.server_port}"
        replies = iter([f"FETCH http://{address}/net/", "PROPOSE 0 community=secret1"])

        def fetch_fn(url):
            import urllib.request
            return urllib.request.urlopen(url.replace("https://", "http://"), timeout=5).read().decode()

        result = ai_onboard.run(address, fetch_fn, "set the snmp community", "fake-key", llm_call=lambda *a, **k: next(replies))
        self.assertEqual(len(result["transcript"]), 4)  # fetch, reply, fetch, reply
        self.assertEqual(result["proposal"]["fields"]["community"], "secret1")

    def test_ai_onboard_refuses_to_leave_the_printers_own_host(self):
        from app import ai_onboard
        pages = {"/": "<html></html>"}
        srv = self._fake_printer_server(pages)
        address = f"127.0.0.1:{srv.server_port}"

        def fetch_fn(url):
            import urllib.request
            return urllib.request.urlopen(url.replace("https://", "http://"), timeout=5).read().decode()

        result = ai_onboard.run(address, fetch_fn, "goal", "fake-key",
                                llm_call=lambda *a, **k: "FETCH https://evil.example/steal")
        self.assertIsNone(result["proposal"])
        self.assertTrue(any(s.get("refused") == "https://evil.example/steal" for s in result["transcript"]))

    def test_ai_onboard_stops_at_the_step_limit(self):
        from app import ai_onboard
        pages = {"/": "<html></html>"}
        srv = self._fake_printer_server(pages)
        address = f"127.0.0.1:{srv.server_port}"

        def fetch_fn(url):
            import urllib.request
            return urllib.request.urlopen(url.replace("https://", "http://"), timeout=5).read().decode()

        result = ai_onboard.run(address, fetch_fn, "goal", "fake-key", max_steps=2,
                                llm_call=lambda *a, **k: f"FETCH http://{address}/")
        self.assertIsNone(result["proposal"])
        self.assertIn("step limit", result["done_reason"])

    def test_ai_onboard_apply_only_targets_the_printers_own_address(self):
        from app import ai_onboard
        calls = []
        submit_fn = lambda method, url, fields: (calls.append((method, url, fields)), (200, "OK"))[1]
        ai_onboard.apply_proposal("10.0.0.5", submit_fn, {"action": "https://10.0.0.5/net/snmp", "method": "post", "fields": {"a": "b"}})
        self.assertEqual(calls, [("post", "https://10.0.0.5/net/snmp", {"a": "b"})])
        with self.assertRaises(discovery.Invalid):
            ai_onboard.apply_proposal("10.0.0.5", submit_fn, {"action": "https://evil.example/x", "method": "post", "fields": {}})

    def test_ai_onboard_web_flow_propose_then_apply(self):
        from app import ai_onboard
        pages = {"/": '<form action="/net/snmp" method="post"><input name="community" value="public"></form>'}
        srv = self._fake_printer_server(pages)
        address = f"127.0.0.1:{srv.server_port}"
        self.store.add_driver("acme.zip", driver_zip())
        d = next(iter(self.store.drivers()))
        printer = self.store.validate({"name": "AIPrinter", "address": address.split(":")[0], "protocol": "raw", "port": "9100",
                                       "intent": "required", "target_type": "all_devices", "driver": f"{d}|Acme Label 100"})
        # the printer's address needs its port for this fake server; store it directly since the form only takes a bare host
        printer["address"] = address
        self.store.save_printer(printer)

        def fake_llm(api_key, messages, model=None):
            return "PROPOSE 0 community=onboarded1"

        self.app = create_app(self.dir, Auth(), "k", secure_cookies=False, allow_ai_onboarding=True, ai_api_key="fake",
                              ai_llm_call=fake_llm, graph_factory=lambda t: publisher.Graph(t, self.intune, sleep=lambda s: None))
        self.web = self.app.test_client()
        csrf = self.sign_in()

        off = self.web.post(f"/printers/{printer['id']}/ai-onboard", data={"csrf": csrf, "goal": "x"}, follow_redirects=True)
        self.assertIn(b"Save this printer", off.data)  # no saved credentials yet

        import os
        os.environ["VAULT_KEY"] = __import__("cryptography.fernet", fromlist=["Fernet"]).Fernet.generate_key().decode()
        creds.save(self.store, printer["id"], "admin", "pw")
        page = self.web.post(f"/printers/{printer['id']}/ai-onboard", data={"csrf": csrf, "goal": "set snmp community"},
                             follow_redirects=True)
        self.assertIn(b"onboarded1", page.data)
        applied = self.web.post(f"/printers/{printer['id']}/ai-onboard/apply", data={"csrf": csrf}, follow_redirects=True)
        self.assertIn(b"Applied", applied.data)
        self.assertEqual(pages["_posts"], [("/net/snmp", "community=onboarded1")])

    def test_diagnostics_flags_missing_vault_key_and_orphaned_printer(self):
        from app import diagnostics
        self.store.add_driver("acme.zip", driver_zip())
        d = next(iter(self.store.drivers()))
        p = self.store.validate({"name": "D", "address": "10.0.0.5", "protocol": "raw", "port": "9100",
                                 "intent": "required", "target_type": "all_devices", "driver": f"{d}|Acme Label 100"})
        self.store.save_printer(p)
        checks = diagnostics.run(self.store, {}, token_fn=None)
        by_name = {c["name"]: c for c in checks}
        self.assertEqual(by_name["Credential vault"]["status"], "warn")
        self.assertEqual(by_name["Printer/driver consistency"]["status"], "ok")
        self.assertEqual(by_name["Microsoft Graph"]["status"], "warn")

        self.store.delete_driver(d) if hasattr(self.store, "delete_driver") else self.store._write(
            "drivers.json", {})
        checks2 = diagnostics.run(self.store, {}, token_fn=None)
        orphan = next(c for c in checks2 if c["name"] == "Printer/driver consistency")
        self.assertEqual(orphan["status"], "fail")
        self.assertIn("D", orphan["detail"])

    def test_diagnostics_vault_key_validity_and_graph_failure(self):
        from app import diagnostics
        import cryptography.fernet as fernet
        good = diagnostics.run(self.store, {"VAULT_KEY": fernet.Fernet.generate_key().decode()}, token_fn=None)
        self.assertEqual(next(c for c in good if c["name"] == "Credential vault")["status"], "ok")
        bad = diagnostics.run(self.store, {"VAULT_KEY": "not-a-real-key"}, token_fn=None)
        self.assertEqual(next(c for c in bad if c["name"] == "Credential vault")["status"], "fail")

        def boom():
            raise RuntimeError("no network")
        failing = diagnostics.run(self.store, {}, token_fn=boom)
        self.assertEqual(next(c for c in failing if c["name"] == "Microsoft Graph")["status"], "fail")

    def test_diagnostics_page_renders(self):
        self.sign_in()
        page = self.web.get("/diagnostics")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Packaging (.intunewin)", page.data)

    def test_demo_fake_printer_lpr_survives_an_abrupt_disconnect(self):
        """Regression test for a real bug found by running demo/run_demo.py by hand: the LPR
        listener's buffered reader didn't notice recv() returning no bytes (a closed connection),
        so it spun at 100% CPU forever instead of giving up -- which starved every other thread's
        turn at the GIL badly enough to make unrelated relay operations time out."""
        import resource

        from demo.fake_printer import FakePrinter
        p = FakePrinter("Regression", "127.0.0.250", ("admin", "admin"), raw_port=None, lpr_port=515)
        p.start()
        time.sleep(0.2)
        with socket.create_connection(("127.0.0.250", 515), timeout=2) as conn:
            conn.sendall(b"\x02lp")  # no trailing newline -- the server is left waiting for one
        time.sleep(0.5)
        usage_before = resource.getrusage(resource.RUSAGE_SELF).ru_utime
        time.sleep(1.0)
        usage_after = resource.getrusage(resource.RUSAGE_SELF).ru_utime
        self.assertLess(usage_after - usage_before, 0.3,
                        "a thread is burning CPU instead of blocking on the closed connection")

        # the printer must still work normally afterward
        from app import printjob
        printjob.send_lpr("127.0.0.250", "lp", b"still works\n", timeout=3)
        self.assertIn("lpr", p.last_job)

    def test_install_gate_redirects_until_installed_then_lets_the_real_flow_through(self):
        fresh_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, fresh_dir)
        fresh_intune = FakeIntune()
        app = create_app(fresh_dir, Auth(), "k", secure_cookies=False,
                         graph_factory=lambda t: publisher.Graph(t, fresh_intune, sleep=lambda s: None))
        web = app.test_client()
        store = Store(fresh_dir)
        self.assertFalse(installer.is_installed(store))

        # any page redirects to /install before the first run completes
        r = web.get("/", follow_redirects=True)
        self.assertIn(b"Install PrintDeploy", r.data)

        with web.session_transaction() as s2:
            csrf = s2["csrf"]
        r = web.post("/install", data={"csrf": csrf, "optional": ["ai_onboarding"]})
        self.assertIn(b"Installed", r.data)
        self.assertIn(b"VAULT_KEY", r.data)
        self.assertTrue(installer.is_installed(store))
        self.assertEqual(store._read("install_state.json")["granted_optional"], ["ai_onboarding"])

        # now the real app works normally
        web.get("/auth/callback")
        r = web.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"PrintDeploy", r.data)

    def test_install_is_a_noop_once_already_installed(self):
        self.assertTrue(installer.is_installed(self.store))
        r = self.web.get("/install", follow_redirects=False)
        self.assertEqual(r.status_code, 302)
        self.assertIn("/login", r.headers["Location"])


if __name__ == "__main__":
    unittest.main()
