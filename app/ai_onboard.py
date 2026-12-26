"""AI-assisted onboarding: for a printer whose web UI this app has no built-in plugin for, an LLM
reads the page's forms and proposes how to reach a stated goal (e.g. "enable SNMP with write
community X", "configure scan to email via smtp.example.com"). It can browse further pages on the
SAME printer to find the right menu.

Hard safety rule, not a suggestion: **this module never submits a form by itself.** It only ever
returns a proposal (page, form action, method, fields to set, its reasoning) for a human to review
and then apply with `apply_proposal`. An LLM with standing write access to a physical device's
admin panel, acting on content it fetched itself, is exactly the shape of thing prompt injection
targets -- a compromised or spoofed "printer" page could contain text aimed at the model. Keeping
a human in the loop before anything is actually written is the mitigation, not a nicety.

Every fetch and every proposed/applied change is handed back to the caller to audit-log; this
module does not write to the store itself, to keep it testable without one.
"""
import json

import requests

from .forms import extract_forms
from .store import Invalid

MAX_STEPS = 6
MAX_HTML_CHARS = 20_000
ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"

SYSTEM_PROMPT = """You are configuring a printer's own admin web UI to reach a stated goal.
You are shown one page's forms at a time (action, method, and each field's name/type/current
value/options). Decide the single next step. Reply with EXACTLY one line, one of:
FETCH <url>
PROPOSE <form index> <field name>=<value>; <field name>=<value>
DONE <one line reason, e.g. "goal already satisfied" or "no setting for this found">
Use FETCH only for a URL you saw as a link or form action on pages you were shown, on this same
printer -- never an external URL. Use PROPOSE only when you are confident which form and fields
reach the goal; name only the fields that need to change. Reply with nothing else."""


class LLMError(Invalid):
    pass


def _default_llm_call(api_key, messages, model="claude-sonnet-4-5-20250929"):
    r = requests.post(ANTHROPIC_URL, timeout=60,
                      headers={"x-api-key": api_key, "anthropic-version": "2023-06-01", "content-type": "application/json"},
                      json={"model": model, "max_tokens": 300, "system": SYSTEM_PROMPT, "messages": messages})
    if r.status_code >= 300:
        raise LLMError(f"The AI API returned {r.status_code}.")
    return r.json()["content"][0]["text"].strip()


def _parse_reply(reply, forms):
    line = reply.splitlines()[0].strip() if reply else ""
    if line.startswith("FETCH "):
        return {"step": "fetch", "url": line[6:].strip()}
    if line.startswith("DONE"):
        return {"step": "done", "reason": line[4:].strip(" :")}
    if line.startswith("PROPOSE "):
        rest = line[8:].strip()
        index_str, _, pairs = rest.partition(" ")
        if not index_str.isdigit() or int(index_str) >= len(forms):
            raise LLMError("The AI proposed a form that wasn't shown to it.")
        fields = {}
        for pair in pairs.split(";"):
            if "=" in pair:
                name, _, value = pair.strip().partition("=")
                fields[name.strip()] = value.strip()
        return {"step": "propose", "form_index": int(index_str), "fields": fields}
    raise LLMError(f"The AI's reply didn't match the expected format: {reply[:200]!r}")


def _same_host(url, address):
    from urllib.parse import urlparse
    return urlparse(url).hostname == urlparse(f"//{address}").hostname


def run(address, fetch_fn, goal, api_key, llm_call=_default_llm_call, max_steps=MAX_STEPS):
    """fetch_fn(url) -> html text, GET only, for crawling; must itself only ever hit `address`
    (callers pass something backed by the same restricted fetch the console proxy uses).
    Returns {"transcript": [...], "proposal": {...} or None}.
    """
    transcript = []
    url = f"https://{address}/"
    for _ in range(max_steps):
        try:
            html = fetch_fn(url)
        except requests.RequestException as e:
            transcript.append({"fetched": url, "error": str(e)})
            return {"transcript": transcript, "proposal": None}
        forms = extract_forms(html[:MAX_HTML_CHARS], url)
        transcript.append({"fetched": url, "forms_found": len(forms)})
        message = (f"Goal: {goal}\nCurrent page: {url}\nForms on this page (0-indexed):\n"
                  f"{json.dumps(forms, indent=None)[:MAX_HTML_CHARS]}")
        reply = llm_call(api_key, [{"role": "user", "content": message}])
        decision = _parse_reply(reply, forms)
        transcript.append({"ai_reply": reply})
        if decision["step"] == "done":
            return {"transcript": transcript, "proposal": None, "done_reason": decision["reason"]}
        if decision["step"] == "fetch":
            if not _same_host(decision["url"], address):
                transcript.append({"refused": decision["url"], "reason": "not this printer's own host"})
                return {"transcript": transcript, "proposal": None}
            url = decision["url"]
            continue
        form = forms[decision["form_index"]]
        current = {f["name"]: f["value"] for f in form["fields"]}
        proposal = {"action": form["action"], "method": form["method"], "fields": {**current, **decision["fields"]},
                   "changes": {name: {"old": current.get(name, ""), "new": value}
                               for name, value in decision["fields"].items() if current.get(name, "") != value}}
        if not _same_host(proposal["action"], address):
            transcript.append({"refused": proposal["action"], "reason": "not this printer's own host"})
            return {"transcript": transcript, "proposal": None}
        return {"transcript": transcript, "proposal": proposal}
    return {"transcript": transcript, "proposal": None, "done_reason": "Reached the step limit without a proposal."}


def apply_proposal(address, submit_fn, proposal):
    """submit_fn(method, url, fields) -> (status_code, text). Caller's submit_fn must itself only
    ever reach `address` -- same SSRF discipline as the console proxy."""
    if not _same_host(proposal["action"], address):
        raise Invalid("Refusing to apply a proposal whose action isn't this printer's own address.")
    return submit_fn(proposal["method"], proposal["action"], proposal["fields"])
