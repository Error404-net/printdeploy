#!/usr/bin/env python3
"""The *other* demo: not "explore the features" (that's demo/run_demo.py), but "what happens
from the moment someone clicks Install."

A real one-click deploy (an Azure Marketplace listing, say) provisions infrastructure -- a
container, its network, somewhere to keep secrets -- *before* any of this app's own code runs.
This sandbox has no Docker daemon and no `az`/`bicep` CLI, so that provisioning step itself can't
be built or run here (see STATUS.md). What this script shows is everything from the instant the
container's own process starts for the first time onward, which is real, runs here, and is the
same regardless of which cloud button (or `docker compose up`) got you to that point:

  1. An empty data directory -- nothing installed yet.
  2. The app's first-run gate redirects every request to /install.
  3. /install shows exactly which Graph permissions it's about to ask your tenant admin to grant
     (read from app/installer.py, which is the one list app/main.py's own scope request and
     setup/New-AppRegistration.ps1 are both kept in step with), plus optional higher-trust ones,
     all unchecked by default.
  4. Clicking Install generates this instance's own VAULT_KEY and SECRET_KEY (real entropy, not
     a baked-in default) and records the install.
  5. From there: real Entra sign-in (simulated here, same as demo/run_demo.py), the Quick setup
     wizard, a driver upload, publishing to the simulated Intune tenant, and then Diagnostics /
     Discovery showing "no device has reported in yet" -- the honest state of a brand new
     deployment waiting for its first agent check-in, before any real device exists.

Run it:
    python3 demo/run_fresh_install_demo.py
"""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app.main import create_app  # noqa: E402
from app.store import Store  # noqa: E402
from app import publisher  # noqa: E402


def main():
    from tests.test_app import FakeIntune, Auth

    data_dir = tempfile.mkdtemp(prefix="printdeploy-fresh-install-")
    print(f"(data directory: {data_dir}, starting completely empty -- nothing installed yet)")
    store = Store(data_dir)  # this line is the real "database init": creating the data directory
    intune = FakeIntune()
    auth = Auth()

    app = create_app(data_dir, auth, "will-be-replaced", secure_cookies=False,
                     agent_url="http://127.0.0.1:8098",
                     graph_factory=lambda t: publisher.Graph(t, intune, sleep=lambda s: None))

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8098
    print(f"""
PrintDeploy is running at http://127.0.0.1:{port} -- completely fresh, nothing installed.

Every page redirects to /install until it's completed. Visit it to see:
  - exactly which Graph permissions it's about to request, and why
  - optional, higher-trust permissions (standing API publish, scan manager, AI onboarding),
    unchecked by default
  - clicking "Install" generating this instance's own VAULT_KEY and SECRET_KEY

After that, "Continue to sign-in" takes you into the same app demo/run_demo.py explores --
Quick setup, publishing to the simulated Intune tenant, and Diagnostics / Discovery honestly
showing no device has reported in yet, since none exists.

Ctrl+C to stop.
""")
    app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False, threaded=True)


if __name__ == "__main__":
    main()
