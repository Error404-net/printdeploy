#!/usr/bin/env python3
"""A self-contained demo of PrintDeploy that needs no real Intune tenant and no real printer.

It seeds a temporary data directory with three simulated printers -- backed by real SNMP, raw
and LPR sockets, and a real (if tiny) admin web page, per demo/fake_printer.py -- fronts them
with a fake Microsoft Graph tenant (the same proven stand-in the automated test suite uses, so
nothing here is a one-off), and runs the actual Flask app, unmodified, against both. Open it in
a browser and the "Quick setup", "Groups", querying a printer, the default-credential check,
the on-site relay, AI onboarding and printing a test job are all things you can actually click
through, not a mockup.

Run it:
    python3 demo/run_demo.py

What it is not: a load test, a security test of a real device, or a stand-in for the (separate,
documented-as-such) gaps that need a real tenant -- the Azure "Deploy to Azure" button, a real
Anthropic API call for AI onboarding (this demo scripts a canned reply instead, clearly labeled
as such), or the scan-to-OneDrive manager (needs a real Graph token against graph.microsoft.com,
which nothing in this demo can fake).
"""
import io
import os
import sys
import tempfile
import threading
import time
import webbrowser
import zipfile

# The relay poller is a background thread of this same process (a stand-in for the real,
# separate-machine PowerShell agent), competing for the GIL with the Flask dev server's own
# request threads. Switch threads more eagerly so a few seconds of one request's work can't
# starve the poller's turn -- this matters only for this single-process demo, never for the real
# deployment, where the agent runs as its own OS process on its own machine.
sys.setswitchinterval(0.001)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app import discovery, installer, keys  # noqa: E402
from app.main import create_app  # noqa: E402
from app.store import Store  # noqa: E402
from app import publisher  # noqa: E402
from demo.fake_printer import FakePrinter  # noqa: E402

try:
    from cryptography.fernet import Fernet
except ImportError:
    Fernet = None

INF = '''[Version]
Signature="$Windows NT$"
Class=Printer
[Manufacturer]
%M% = Acme,NTamd64.10.0
[Acme.NTamd64.10.0]
%Label% = INSTALL, USBPRINT\\AcmeL1
[Strings]
M="Acme"
Label="Acme Demo Printer"
'''


def driver_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("d/acme.inf", INF)
        z.writestr("d/acme.cat", "x")
        z.writestr("d/acme.dll", "y")
    buf.seek(0)
    return buf


def demo_llm_call(api_key, messages, model=None):
    """A scripted stand-in for the real Anthropic API call, so the AI onboarding demo works with
    no network access and no API key. It plays along with whatever form it's shown: the first
    time it sees an SNMP-community field, it proposes changing it; otherwise it gives up cleanly.
    A real deployment passes a real `ai_llm_call` (or none, to use the real Anthropic API) --
    see README.md's "AI onboarding" section."""
    text = messages[-1]["content"] if isinstance(messages[-1]["content"], str) else str(messages[-1]["content"])
    if "community" in text:
        return "PROPOSE 0 community=demo-onboarded-1"
    return "DONE No matching field found on this page."


def main():
    from tests.test_app import FakeIntune, Auth  # the same simulated tenant the test suite verifies against

    data_dir = tempfile.mkdtemp(prefix="printdeploy-demo-")
    store = Store(data_dir)
    # This demo shows the app already past its one-time first-run install (see demo/run_fresh_install_demo.py
    # for that part of the story) -- straight into the features themselves.
    installer.install(store, ["ai_onboarding"])
    intune = FakeIntune()
    auth = Auth()
    vault_key = Fernet.generate_key().decode() if Fernet else None
    if vault_key:
        os.environ["VAULT_KEY"] = vault_key

    printers = [
        FakePrinter("Front Desk MFP", "127.0.0.2", ("admin", "admin"), raw_port=9100),
        FakePrinter("Secure Office Printer", "127.0.0.3", ("svc_print", "K9$mQ2vLx!"), raw_port=9100),
        FakePrinter("Warehouse Label Printer", "127.0.0.4", ("admin", "admin2024"), raw_port=None, lpr_port=515),
    ]
    for p in printers:
        p.start()
    time.sleep(0.3)  # let the listener sockets come up before anything tries to reach them

    store.add_driver("acme.zip", driver_zip())
    driver_id = next(iter(store.drivers()))
    rows = [
        {"name": "Front Desk MFP", "address": "127.0.0.2", "protocol": "raw", "port": "9100"},
        {"name": "Secure Office Printer", "address": "127.0.0.3", "protocol": "raw", "port": "9100"},
        {"name": "Warehouse Label Printer", "address": "127.0.0.4", "protocol": "lpr", "queue": "lp",
         "relay_via": "DEMO-RELAY"},
    ]
    for row in rows:
        printer = store.validate({**row, "intent": "required", "target_type": "all_devices",
                                  "driver": f"{driver_id}|Acme Demo Printer"})
        store.save_printer(printer)

    discovery.save(store, enabled=True)
    agent_token = discovery.settings(store)["token"]
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    base_url = f"http://127.0.0.1:{port}"
    print(f"(data directory: {data_dir})")

    app = create_app(data_dir, auth, "demo-secret-key", secure_cookies=False,
                     agent_url=base_url, allow_api_publish=False,
                     allow_cred_check=True, allow_ai_onboarding=True, ai_api_key="demo-key",
                     ai_llm_call=demo_llm_call,
                     graph_factory=lambda t: publisher.Graph(t, intune, sleep=lambda s: None))

    relay_stop = threading.Event()
    threading.Thread(target=run_relay_poller, args=(base_url, agent_token, "DEMO-RELAY", relay_stop),
                     daemon=True).start()

    print_banner(port)
    try:
        # threaded=True: the on-site relay poller and a browser/API client both hit this server
        # concurrently; without it, Flask's dev server serializes them one request at a time,
        # which starves the relay poller and makes every relayed operation time out.
        app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False, threaded=True)
    finally:
        relay_stop.set()


def run_relay_poller(base_url, token, device, stop_event):
    """A minimal stand-in for Relay.ps1's poll loop, in Python so the demo needs no Windows agent
    or PowerShell to show the relay path end to end. The real agent (app/device/Relay.ps1) speaks
    the identical claim/complete protocol against the identical routes."""
    import json
    import urllib.request

    from app import query

    def call(method, path, body=None):
        req = urllib.request.Request(base_url + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read() or b"{}")

    while not stop_event.is_set():
        try:
            job = call("GET", f"/api/agent/relay/claim?device={device}")
            if job.get("op"):
                args = job["args"]
                try:
                    if job["op"] == "snmp_get":
                        value = query.snmp_get(args["address"], args["oid"], args.get("community", "public"))
                        result = str(value) if value is not None else ""
                    elif job["op"] == "snmp_set":
                        query.snmp_set(args["address"], args["oid"], args["value"], args.get("community", "private"))
                        result = "True"
                    elif job["op"] == "tcp_check":
                        import socket
                        with socket.create_connection((args["address"], int(args["port"])), timeout=3):
                            result = "True"
                    elif job["op"] == "lpr_print":
                        import base64

                        from app import printjob
                        printjob.send_lpr(args["address"], args["queue"], base64.b64decode(args["data_b64"]))
                        result = "True"
                    elif job["op"] == "raw_print":
                        import base64

                        from app import printjob
                        printjob.send_raw(args["address"], int(args["port"]), base64.b64decode(args["data_b64"]))
                        result = "True"
                    else:
                        result, error = None, f"unknown op {job['op']}"
                    call("POST", f"/api/agent/relay/{job['id']}/complete", {"result": result})
                except Exception as e:
                    call("POST", f"/api/agent/relay/{job['id']}/complete", {"error": str(e)})
        except Exception:
            pass
        time.sleep(1)


def print_banner(port):
    print(f"""
PrintDeploy demo is running at http://127.0.0.1:{port}

Sign in:      visit the URL above and click "Sign in" (this demo auto-signs-in as admin@example.com --
              no real Microsoft tenant involved)

Three simulated printers were seeded, each a real listener on loopback, not a mock:
  Front Desk MFP          127.0.0.2   web login admin / admin        <- intentionally weak, for the
                                                                          default-credential check demo
  Secure Office Printer   127.0.0.3   web login svc_print / K9$mQ2vLx!  <- contrast: not vulnerable
  Warehouse Label Printer 127.0.0.4   LPR, relayed through "DEMO-RELAY" (a Python stand-in for the
                                                                          real PowerShell agent, running
                                                                          as a background thread of this
                                                                          same process)

Things to click through:
  1. Printers > Front Desk MFP > "Check for default credentials" -- finds admin/admin
  2. Printers > Secure Office Printer > same check -- reports not vulnerable
  3. Printers > any printer > Query -- real SNMP over a real UDP socket
  4. Groups > Assignment filters -- create one, see it usable as a target
  5. Printers > Front Desk MFP > save web credentials (admin/admin), then "Open web page" (the
     console proxy) and "AI onboarding" -- ask it to "set the snmp write community to X"; it proposes
     a change (this demo scripts the LLM's reply so no API key is needed), you approve it, and the
     fake printer's admin page really gets the POST
  6. Printers > Warehouse Label Printer > Query / print a test job -- goes through the on-site relay
     job queue, not straight from this server, the same as it would for a printer this server can't
     reach directly
  7. Diagnostics -- the app's own self-check page; everything should read OK or an expected Warning
     (AI onboarding's key check passes because this demo sets a fake one; Microsoft Graph warns if
     you haven't signed in yet in this browser session)

Not covered by this demo (needs a real tenant -- see STATUS.md): the Azure deploy button, a live
Anthropic API call, and the scan-to-OneDrive manager.

Ctrl+C to stop.
""")


if __name__ == "__main__":
    main()
