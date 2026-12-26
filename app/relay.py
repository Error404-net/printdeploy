"""Lets an on-site agent (the Discovery agent, or a dedicated relay node) run an SNMP or
reachability check against a printer this server cannot route to directly -- the common case
when the server runs off-site (e.g. in Azure) but the printers sit on the customer's own LAN.

The agent already polls outward over HTTPS (no inbound hole needed), so jobs are a short-poll
queue: the server enqueues a job for a named device, the agent's relay loop claims and runs it,
and posts the result back. A browser/API request that needs it waits (briefly) for that result.
"""
import datetime
import time
import uuid

from .store import Invalid

MAX_PENDING = 200
JOB_TTL_SECONDS = 120
ALLOWED_OPS = ("snmp_get", "snmp_set", "tcp_check", "raw_print", "lpr_print")


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _sweep(jobs):
    cutoff = _now() - datetime.timedelta(seconds=JOB_TTL_SECONDS)
    return {jid: j for jid, j in jobs.items() if datetime.datetime.fromisoformat(j["created"]) > cutoff}


def enqueue(store, device, op, args):
    if op not in ALLOWED_OPS:
        raise Invalid(f"Unknown relay operation '{op}'.")
    job_id = uuid.uuid4().hex
    with store.lock:
        jobs = _sweep(store._read("relay_jobs.json"))
        if len(jobs) >= MAX_PENDING:
            raise Invalid("Too many relay jobs are already queued. Try again shortly.")
        jobs[job_id] = {"device": device, "op": op, "args": args, "status": "pending",
                        "result": None, "created": _now().isoformat()}
        store._write("relay_jobs.json", jobs)
    return job_id


def claim(store, device):
    """The agent's own call: the oldest pending job for this device, or None."""
    with store.lock:
        jobs = _sweep(store._read("relay_jobs.json"))
        pending = sorted((j for j in jobs.items() if j[1]["device"] == device and j[1]["status"] == "pending"),
                         key=lambda j: j[1]["created"])
        if not pending:
            store._write("relay_jobs.json", jobs)
            return None
        job_id, job = pending[0]
        job["status"] = "claimed"
        store._write("relay_jobs.json", jobs)
        return {"id": job_id, "op": job["op"], "args": job["args"]}


def complete(store, job_id, result=None, error=None):
    with store.lock:
        jobs = store._read("relay_jobs.json")
        if job_id not in jobs:
            return  # already timed out and swept server-side; nothing to report into
        jobs[job_id]["status"] = "error" if error else "done"
        jobs[job_id]["result"] = str(result)[:4000] if result is not None else None
        jobs[job_id]["error"] = str(error)[:500] if error else None
        store._write("relay_jobs.json", jobs)


def wait(store, job_id, timeout=15, poll=0.3, sleep=time.sleep):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = store._read("relay_jobs.json").get(job_id)
        if not job:
            raise Invalid("The relay job expired before the on-site agent picked it up.")
        if job["status"] == "done":
            with store.lock:
                jobs = store._read("relay_jobs.json")
                jobs.pop(job_id, None)
                store._write("relay_jobs.json", jobs)
            return job["result"]
        if job["status"] == "error":
            with store.lock:
                jobs = store._read("relay_jobs.json")
                jobs.pop(job_id, None)
                store._write("relay_jobs.json", jobs)
            raise Invalid(f"The on-site agent reported: {job['error']}")
        sleep(poll)
    raise Invalid("No on-site agent for that device answered in time. Is it running and does it have this device name?")


def run(store, device, op, args, timeout=15):
    return wait(store, enqueue(store, device, op, args), timeout=timeout)
