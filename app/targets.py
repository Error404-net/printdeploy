"""Where a printer (or companion app) gets assigned: a named group, every device, or a group
narrowed by an Intune assignment filter. One extra step beyond groups.py, which only manages
the group objects themselves.
"""
from .store import Invalid

FILTER_BASE = "/deviceManagement/assignmentFilters"


def list_filters(graph):
    return [f for f in graph.call("GET", FILTER_BASE, params={"$top": "999"})["value"]
            if f.get("platform") in ("windows10AndLater", "unknown")]


def create_filter(graph, name, rule):
    name = (name or "").strip()
    if not name:
        raise Invalid("Give the filter a name.")
    if not rule.strip():
        raise Invalid("Write a filter rule, e.g. (device.model -eq \"ZT411\")")
    return graph.call("POST", FILTER_BASE, {"displayName": name, "platform": "windows10AndLater",
                                            "rule": rule.strip(), "assignmentFilterManagementType": "devices"})


def resolve(graph, spec):
    """spec: {"type": "group"|"all_devices", "groups": [names], "filter": name or "", "filter_mode": "include"|"exclude"}

    Returns a list of Graph assignment target objects, one per group (or one for all_devices).
    """
    filter_id, filter_mode = None, spec.get("filter_mode") or "include"
    if spec.get("filter"):
        escaped = spec["filter"].replace("'", "''")
        found = graph.call("GET", FILTER_BASE, params={"$filter": f"displayName eq '{escaped}'"})["value"]
        if len(found) != 1:
            raise Invalid(f"Expected one assignment filter named '{spec['filter']}', found {len(found)}.")
        filter_id = found[0]["id"]

    def target(base):
        if filter_id:
            base = {**base, "deviceAndAppManagementAssignmentFilterId": filter_id,
                    "deviceAndAppManagementAssignmentFilterType": filter_mode}
        return base

    if spec.get("type") == "all_devices":
        return [target({"@odata.type": "#microsoft.graph.allDevicesAssignmentTarget"})]
    if not spec.get("groups"):
        raise Invalid("Choose at least one group, or target all devices.")
    return [target({"@odata.type": "#microsoft.graph.groupAssignmentTarget", "groupId": g})
            for g in graph.group_ids(spec["groups"])]
