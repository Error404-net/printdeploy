"""Proxies a printer's own web page using saved credentials, so an admin does not need to know them.

Plain reverse proxy: it does not rewrite links, so pages that use absolute URLs or heavy JavaScript
may not fully work. GET and POST only. The target is always the printer's own stored address, never
anything from the request, so this cannot be used to reach other hosts.
"""
import requests
from werkzeug.datastructures import Headers

HOP_BY_HOP = {"connection", "keep-alive", "transfer-encoding", "content-encoding", "content-length"}


def proxy(printer, creds, subpath, method, body, headers, query_string):
    url = f"https://{printer['address']}/{subpath}"
    kwargs = dict(params=query_string, data=body, timeout=15, allow_redirects=False, verify=False,
                  auth=creds, headers={k: v for k, v in headers if k.lower() not in ("host", "cookie")})
    try:
        r = requests.request(method, url, **kwargs)
    except requests.exceptions.SSLError:
        r = requests.request(method, url.replace("https://", "http://", 1), **kwargs)
    except requests.RequestException as e:
        return f"Could not reach the printer: {e}", 502, {}
    passthrough = Headers((k, v) for k, v in r.headers.items() if k.lower() not in HOP_BY_HOP)
    return r.content, r.status_code, passthrough.to_wsgi_list()


def fetch(url, creds, timeout=15):
    """GET used by AI onboarding to read a page. Raises on failure; callers decide how to react."""
    try:
        r = requests.get(url, auth=creds, timeout=timeout, verify=False)
    except requests.exceptions.SSLError:
        r = requests.get(url.replace("https://", "http://", 1), auth=creds, timeout=timeout, verify=False)
    r.raise_for_status()
    return r.text


def submit(method, url, fields, creds, timeout=15):
    """The one call that actually changes a printer's setting, used only once a human confirms."""
    kwargs = dict(auth=creds, timeout=timeout, verify=False, allow_redirects=False)
    data = {"data": fields} if method.lower() == "post" else {"params": fields}
    try:
        r = requests.request(method, url, **kwargs, **data)
    except requests.exceptions.SSLError:
        r = requests.request(method, url.replace("https://", "http://", 1), **kwargs, **data)
    return r.status_code, r.text[:2000]
