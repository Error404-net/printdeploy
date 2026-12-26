"""Entra group management, limited to security groups whose names start with the configured prefix."""
import re

from .publisher import GRAPH, PublishError
from .store import Invalid

GUID = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
FIELDS = "id,displayName,description,groupTypes,securityEnabled,isAssignableToRole"


def _quote(text):
    return text.replace("'", "''")


def _guid(value):
    if not GUID.fullmatch(value or ""):
        raise Invalid("Not a valid id.")
    return value


def _manageable(group, prefix):
    return (group.get("displayName", "").lower().startswith(prefix.lower())
            and group.get("securityEnabled") is True
            and not group.get("isAssignableToRole")              # never groups that can hold admin roles
            and "DynamicMembership" not in group.get("groupTypes", []))


def _pages(graph, path, params=None):
    items = []
    while path:
        page = graph.call("GET", path, params=params)
        items += page.get("value", [])
        path, params = page.get("@odata.nextLink", "").removeprefix(GRAPH), None
    return items


def listing(graph, prefix):
    found = _pages(graph, "/groups", {"$filter": f"startswith(displayName,'{_quote(prefix)}')",
                                      "$select": FIELDS, "$top": "999"})
    return sorted((g for g in found if _manageable(g, prefix)), key=lambda g: g["displayName"].lower())


def get(graph, prefix, group_id):
    group = graph.call("GET", f"/groups/{_guid(group_id)}", params={"$select": FIELDS})
    if not _manageable(group, prefix):
        raise Invalid(f"This tool only manages security groups starting with '{prefix}'.")
    return group


def create(graph, prefix, name, description=""):
    name = (name or "").strip()
    if name.lower().startswith(prefix.lower()):
        name = name[len(prefix):]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,80}", name):
        raise Invalid("Group names use letters, digits, spaces, dots, hyphens and underscores.")
    full = prefix + name
    if graph.call("GET", "/groups", params={"$filter": f"displayName eq '{_quote(full)}'", "$select": "id"})["value"]:
        raise Invalid(f"'{full}' already exists.")
    body = {"displayName": full, "mailEnabled": False, "securityEnabled": True,
            "mailNickname": re.sub(r"[^A-Za-z0-9._-]", "", full)[:64]}
    if description.strip():
        body["description"] = description.strip()[:500]
    return graph.call("POST", "/groups", body)


def members(graph, prefix, group_id):
    get(graph, prefix, group_id)
    found = _pages(graph, f"/groups/{group_id}/members", {"$top": "999"})
    return [{"id": m["id"], "name": m.get("userPrincipalName") or m.get("displayName", m["id"]),
             "kind": m.get("@odata.type", "").rsplit(".", 1)[-1]} for m in found]


def find(graph, kind, name):
    collections = {"user": ("/users", "userPrincipalName"), "device": ("/devices", "displayName"),
                   "group": ("/groups", "displayName")}
    if kind not in collections:
        raise Invalid("Choose user, device or group.")
    path, field = collections[kind]
    found = graph.call("GET", path, params={"$filter": f"{field} eq '{_quote(name)}'", "$select": "id"})["value"]
    if len(found) != 1:
        raise Invalid(f"Expected one {kind} '{name}', found {len(found)}.")
    return found[0]["id"]


def add(graph, prefix, group_id, kind, names):
    """Adds each named object. Returns (number added, list of problems)."""
    get(graph, prefix, group_id)
    present = {m["id"] for m in members(graph, prefix, group_id)}
    added, problems = 0, []
    for name in names[:200]:
        try:
            object_id = find(graph, kind, name)
            if object_id == group_id:
                raise Invalid("A group cannot contain itself.")
            if object_id not in present:
                graph.call("POST", f"/groups/{group_id}/members/$ref",
                           {"@odata.id": f"{GRAPH}/directoryObjects/{object_id}"})
                present.add(object_id)
                added += 1
        except (Invalid, PublishError) as e:
            problems.append(f"{name}: {e}")
    return added, problems


def remove(graph, prefix, group_id, member_id):
    get(graph, prefix, group_id)
    graph.call("DELETE", f"/groups/{group_id}/members/{_guid(member_id)}/$ref")


def target(store, group_name, printer_ids, busy):
    """Make exactly these printers target the group. Returns how many printers changed."""
    changed = 0
    with store.lock:
        for pid, p in store.printers().items():
            has = any(g.lower() == group_name.lower() for g in p["groups"])
            want = pid in printer_ids
            if has == want or busy(pid):
                continue
            rest = [g for g in p["groups"] if g.lower() != group_name.lower()]
            store.save_printer({**p, "groups": rest + ([group_name] if want else []), "published": False})
            changed += 1
    return changed
