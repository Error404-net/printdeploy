"""Extracts a page's forms into plain data: what an AI reasoning step needs, without handing it
raw HTML (less text to pay for, and strips scripts/styles that aren't form data anyway)."""
from html.parser import HTMLParser
from urllib.parse import urljoin

MAX_FORMS = 15
MAX_FIELDS_PER_FORM = 40


class _FormExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms, self._current, self._text_target, self._option_target, self._skip = [], None, None, None, 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "form" and len(self.forms) < MAX_FORMS:
            self._current = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "fields": []}
            self.forms.append(self._current)
        elif tag in ("input", "select", "textarea") and self._current is not None:
            if len(self._current["fields"]) >= MAX_FIELDS_PER_FORM:
                return
            field = {"name": a.get("name", ""), "type": a.get("type", "text") if tag == "input" else tag,
                    "value": a.get("value", "")}
            self._current["fields"].append(field)
            if tag == "select":
                field["options"] = []
            if tag == "textarea":
                self._text_target = field
        elif tag == "option" and self._current is not None and self._current["fields"] and self._current["fields"][-1]["type"] == "select":
            self._option_target = {"value": a.get("value", ""), "text": ""}
            self._current["fields"][-1]["options"].append(self._option_target)

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._skip = max(0, self._skip - 1)
        elif tag == "form":
            self._current, self._text_target = None, None
        elif tag == "textarea":
            self._text_target = None
        elif tag == "option":
            self._option_target = None

    def handle_data(self, data):
        if self._skip or self._current is None:
            return
        if self._text_target is not None:
            self._text_target["value"] += data
        elif self._option_target is not None:
            self._option_target["text"] += data


def extract_forms(html, base_url):
    parser = _FormExtractor()
    parser.feed(html)
    for form in parser.forms:
        form["action"] = urljoin(base_url, form["action"] or base_url)
        form["fields"] = [f for f in form["fields"] if f["name"]]
    return parser.forms
