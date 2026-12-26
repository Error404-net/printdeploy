"""Create or update a Win32 app in Intune through Microsoft Graph, as the signed-in admin."""
import base64
import time

import requests

from . import package, targets

# The Win32 app upload calls are the ones the IntuneWin32App module uses, on the beta endpoint.
GRAPH = "https://graph.microsoft.com/beta"
APP = "#microsoft.graph.win32LobApp"
BLOCK = 6 * 1024 * 1024
COMMAND = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File "


class PublishError(Exception):
    pass


class Graph:
    def __init__(self, token, session=None, sleep=time.sleep):
        self.token, self.http, self.sleep = token, session or requests.Session(), sleep

    def call(self, method, path, body=None, params=None, missing_ok=False):
        for attempt in range(4):
            r = self.http.request(method, GRAPH + path, json=body, params=params, timeout=60,
                                  headers={"Authorization": f"Bearer {self.token}"})
            if r.status_code not in (429, 503):
                break
            self.sleep(int(r.headers.get("Retry-After", 5)))
        if r.status_code == 404 and missing_ok:
            return None
        if r.status_code >= 300:
            raise PublishError(f"Graph {method} {path} returned {r.status_code}: {r.text[:500]}")
        return r.json() if r.content else {}

    def get_binary(self, path):
        r = self.http.request("GET", GRAPH + path, timeout=30, headers={"Authorization": f"Bearer {self.token}"})
        return r.content if r.status_code == 200 else None

    def group_ids(self, names):
        ids = []
        for name in names:
            escaped = name.replace("'", "''")
            found = self.call("GET", "/groups", params={"$filter": f"displayName eq '{escaped}'",
                                                        "$select": "id,displayName"})["value"]
            if len(found) != 1:
                raise PublishError(f"Expected one group named '{name}', found {len(found)}.")
            ids.append(found[0]["id"])
        return ids

    def wait(self, path, state):
        for _ in range(120):
            f = self.call("GET", path)
            if f.get("uploadState") == state:
                return f
            if f.get("uploadState", "").endswith(("Failed", "TimedOut")):
                raise PublishError(f"Intune reported {f['uploadState']}.")
            self.sleep(2)
        raise PublishError(f"Timed out waiting for {state}.")

    def upload(self, sas, content):
        blocks = []
        for n, start in enumerate(range(0, len(content), BLOCK)):
            block_id = base64.b64encode(f"block-{n:06d}".encode()).decode()
            r = self.http.put(sas, params={"comp": "block", "blockid": block_id},
                              data=content[start:start + BLOCK], headers={"x-ms-blob-type": "BlockBlob"}, timeout=300)
            if r.status_code >= 300:
                raise PublishError(f"Upload to storage failed: {r.status_code}")
            blocks.append(f"<Latest>{block_id}</Latest>")
        xml = '<?xml version="1.0" encoding="utf-8"?><BlockList>' + "".join(blocks) + "</BlockList>"
        r = self.http.put(sas, params={"comp": "blocklist"}, data=xml.encode(), timeout=120)
        if r.status_code >= 300:
            raise PublishError(f"Finishing the storage upload failed: {r.status_code}")


def win32_body(name, description, notes, install, uninstall, detect, requirement=None):
    encode = lambda text: base64.b64encode(text.encode()).decode()
    body = {
        "@odata.type": APP,
        "displayName": name,
        "description": description,
        "publisher": "PrintDeploy",
        "notes": notes,
        "fileName": "IntunePackage.intunewin",
        "setupFilePath": install,
        "installCommandLine": COMMAND + install,
        "uninstallCommandLine": COMMAND + uninstall,
        "installExperience": {"runAsAccount": "system", "deviceRestartBehavior": "suppress"},
        "allowedArchitectures": "x64",
        "applicableArchitectures": "none",
        "minimumSupportedWindowsRelease": "2H20",
        "returnCodes": [{"returnCode": 0, "type": "success"}, {"returnCode": 3010, "type": "softReboot"},
                        {"returnCode": 1618, "type": "retry"}],
        "detectionRules": [{"@odata.type": "#microsoft.graph.win32LobAppPowerShellScriptDetection",
                            "enforceSignatureCheck": False, "runAs32Bit": False,
                            "scriptContent": encode(detect)}],
        "requirementRules": [],
    }
    if requirement:
        body["requirementRules"] = [{
            "@odata.type": "#microsoft.graph.win32LobAppPowerShellScriptRequirement",
            "displayName": "OnSite.ps1", "runAsAccount": "system", "enforceSignatureCheck": False,
            "runAs32Bit": False, "scriptContent": encode(requirement),
            "detectionType": "string", "operator": "equal", "detectionValue": "OnSite"}]
    return body


def app_body(printer):
    config = package.device_config(printer)
    return win32_body(
        f"Printer - {printer['name']}", f"{printer['model']} at {printer['address']}",
        f"printdeploy:{printer['id']}", "Install-Printer.ps1", "Uninstall-Printer.ps1",
        package.script("Detect.ps1", config),
        package.script("Requirement.ps1", config) if printer["subnets"] else None)


def target_spec(printer):
    return {"type": printer.get("target_type") or "group", "groups": printer["groups"],
            "filter": printer.get("filter_name") or "", "filter_mode": printer.get("filter_mode") or "include"}


def publish(graph, printer, driver_dir, save, progress):
    """Publishes and assigns. `save` persists the printer as soon as the app id is known."""
    progress("Checking target")
    assignment_targets = targets.resolve(graph, target_spec(printer))
    progress("Building package")
    content, meta = package.build(printer, driver_dir)

    def remember(app_id):
        printer["app_id"] = app_id
        save(printer)

    publish_app(graph, printer.get("app_id"), app_body(printer), content, meta, assignment_targets,
                printer["intent"], remember, progress)
    printer["published"] = True
    save(printer)
    progress("Done")


def publish_app(graph, app_id, body, content, meta, assignment_targets, intent, remember, progress):
    base = "/deviceAppManagement/mobileApps"
    if not (app_id and graph.call("GET", f"{base}/{app_id}", missing_ok=True)):
        progress("Creating app")
        app_id = graph.call("POST", base, body)["id"]
        remember(app_id)
    app = f"{base}/{app_id}"
    versions = f"{app}/microsoft.graph.win32LobApp/contentVersions"
    version = graph.call("POST", versions, {})["id"]
    files = f"{versions}/{version}/files"
    file_id = graph.call("POST", files, {"@odata.type": "#microsoft.graph.mobileAppContentFile",
                                         "name": "IntunePackage.intunewin", "size": meta["size"],
                                         "sizeEncrypted": len(content), "manifest": None,
                                         "isDependency": False})["id"]
    progress("Uploading")
    sas = graph.wait(f"{files}/{file_id}", "azureStorageUriRequestSuccess")["azureStorageUri"]
    graph.upload(sas, content)
    graph.call("POST", f"{files}/{file_id}/commit", {"fileEncryptionInfo": meta["encryption"]})
    graph.wait(f"{files}/{file_id}", "commitFileSuccess")
    # New content and new detection rules go live together.
    graph.call("PATCH", app, {**body, "committedContentVersion": version})

    progress("Assigning")
    graph.call("POST", f"{app}/assign", {"mobileAppAssignments": [{
        "@odata.type": "#microsoft.graph.mobileAppAssignment", "intent": intent, "target": t,
    } for t in assignment_targets]})
    progress("Done")
