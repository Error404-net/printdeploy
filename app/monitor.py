"""Polls managed printers and posts an alert when one goes offline, recovers or runs low."""
import datetime
import logging
import os
import threading
import time

import requests

from . import creds, query

LEVEL = "1.3.6.1.2.1.43.11.1.1.9.1."
MAXIMUM = "1.3.6.1.2.1.43.11.1.1.8.1."
PAGES = "1.3.6.1.2.1.43.10.2.1.4.1.1"


def check(printer, snmp=query.snmp_get, probe=query.query, community=None):
    community = community or os.environ.get("SNMP_COMMUNITY", "public")
    online = probe(printer)["reachable"]
    status = {"online": online, "supplies": [], "pages": None,
              "checked": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")}
    if online:
        status["pages"] = snmp(printer["address"], PAGES, community)
        for index in range(1, 5):
            level = snmp(printer["address"], LEVEL + str(index), community)
            maximum = snmp(printer["address"], MAXIMUM + str(index), community)
            if level is None:
                break
            # Negative values mean "unknown" in the Printer MIB.
            if isinstance(level, int) and isinstance(maximum, int) and level >= 0 and maximum > 0:
                status["supplies"].append(round(100 * level / maximum))
    return status


def alerts(name, old, new, threshold):
    out = []
    if old.get("online", True) and not new["online"]:
        out.append(f"{name} is offline.")
    if old.get("online") is False and new["online"]:
        out.append(f"{name} is back online.")
    low = lambda s: any(p <= threshold for p in s.get("supplies", []))
    # Stay quiet while it is still low; keep the old state across outages.
    if low(new) and not low(old):
        out.append(f"{name} is low on supplies ({min(new['supplies'])}%).")
    return out


def run_once(store, notify, threshold, check_printer=check):
    previous = store._read("status.json")
    current = {}
    for pid, printer in store.printers().items():
        old = previous.get(pid, {})
        new = check_printer(printer, community=creds.read_snmp(store, pid)) if check_printer is check else check_printer(printer)
        if not new["online"]:
            new["supplies"] = old.get("supplies", [])
        messages = alerts(printer["name"], old, new, threshold)
        try:
            for message in messages:
                notify(message)
        except requests.RequestException:
            logging.exception("alert not delivered; will retry")
            new = old  # leave the state so the alert fires again
        current[pid] = new
    with store.lock:
        store._write("status.json", current)


def webhook(url):
    def notify(message):
        requests.post(url, json={"text": message}, timeout=15).raise_for_status()
    return notify


def start(store, minutes, url, threshold):
    notify = webhook(url) if url else lambda m: logging.warning("printer alert: %s", m)

    def loop():
        while True:
            try:
                run_once(store, notify, threshold)
            except Exception:
                logging.exception("monitoring pass failed")
            time.sleep(minutes * 60)

    threading.Thread(target=loop, daemon=True).start()
