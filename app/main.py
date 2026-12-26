"""Web UI. Admins sign in with Entra ID and publish with their own permissions."""
import os
import secrets
import threading

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for

from . import ai_onboard, api, console, creds, cups, diagnostics, discovery, groups, installer, keys, monitor, publisher, query, relay, scanmanager, targets, theme
from .store import MAX_BYTES, Invalid, Store

SCOPES = ["DeviceManagementApps.ReadWrite.All", "DeviceManagementConfiguration.ReadWrite.All",
          "Group.ReadWrite.All", "User.ReadBasic.All", "Device.Read.All"]
ROLE = "PrinterAdmin"


class EntraAuth:
    """Authorization-code sign-in. Tokens stay in server memory, never in the cookie."""

    def __init__(self, tenant, client_id, secret, base_url):
        import msal
        self.msal = msal
        self.args = dict(client_id=client_id, client_credential=secret,
                         authority=f"https://login.microsoftonline.com/{tenant}")
        self.redirect_uri = base_url.rstrip("/") + "/auth/callback"
        self.caches, self.flows = {}, {}

    def _app(self, sid):
        cache = self.caches.setdefault(sid, self.msal.SerializableTokenCache())
        return self.msal.ConfidentialClientApplication(token_cache=cache, **self.args)

    def start(self, sid):
        self.flows[sid] = self._app(sid).initiate_auth_code_flow(SCOPES, redirect_uri=self.redirect_uri)
        return self.flows[sid]["auth_uri"]

    def finish(self, sid, args):
        result = self._app(sid).acquire_token_by_auth_code_flow(self.flows.pop(sid, {}), args)
        claims = result.get("id_token_claims", {})
        if "error" in result or ROLE not in claims.get("roles", []):
            return None
        return claims.get("preferred_username", "unknown")

    def token(self, sid):
        app = self._app(sid)
        accounts = app.get_accounts()
        result = app.acquire_token_silent(SCOPES, account=accounts[0]) if accounts else None
        return (result or {}).get("access_token")

    def app_token(self):
        """Unattended token, used only for API publishing when the operator enabled it."""
        app = self.msal.ConfidentialClientApplication(**self.args)
        result = app.acquire_token_for_client(["https://graph.microsoft.com/.default"])
        return result.get("access_token")

    def forget(self, sid):
        self.caches.pop(sid, None)


def create_app(data_dir, auth, secret_key, graph_factory=publisher.Graph, secure_cookies=True, agent_url="", allow_api_publish=False, group_prefix="SG-Print-", allow_cred_check=False, allow_ai_onboarding=False, ai_api_key=None, ai_llm_call=None):
    app = Flask(__name__)
    app.config.update(SECRET_KEY=secret_key, MAX_CONTENT_LENGTH=MAX_BYTES,
                      SESSION_COOKIE_SECURE=secure_cookies, SESSION_COOKIE_SAMESITE="Lax")
    store = Store(data_dir)
    jobs, running = {}, threading.Lock()
    ai_proposals = {}  # printer_id -> the last run's proposal, pending a human's confirm or discard

    @app.context_processor
    def inject_theme():
        if "user" not in session:
            return {"brand_color": theme.DEFAULT["color"], "brand_logo": None}
        color, logo = theme.current(graph_factory, lambda: auth.token(session["sid"]))
        return {"brand_color": color, "brand_logo": logo}

    @app.before_request
    def guard():
        if request.path.startswith("/api/agent/"):
            # Devices authenticate with the agent token, not a browser session.
            expected = f"Bearer {discovery.settings(store)['token']}"
            if not secrets.compare_digest(request.headers.get("Authorization", "").encode(), expected.encode()):
                abort(401)
            if (request.content_length or 0) > 1_000_000:
                abort(413)
            return None
        if request.path == "/mcp" or request.path.startswith("/api/v1/"):
            if request.path == "/api/v1/openapi.json":
                return None
            origin = request.headers.get("Origin")
            if origin and origin.rstrip("/") != agent_url.rstrip("/"):
                abort(403)
            g.key = keys.check(store, request.headers.get("Authorization", ""))
            if not g.key:
                return {"error": "A valid API key is required."}, 401
            return None
        session.setdefault("sid", secrets.token_hex(16))
        session.setdefault("csrf", secrets.token_hex(16))
        if request.endpoint in ("login", "callback", "static", "install"):
            return None
        if not installer.is_installed(store) and request.endpoint != "install":
            return redirect(url_for("install"))
        if "user" not in session:
            return redirect(url_for("login"))
        if request.method == "POST" and not secrets.compare_digest(
                request.form.get("csrf", "").encode(), session["csrf"].encode()):
            abort(400)

    @app.route("/install", methods=["GET", "POST"])
    def install():
        if installer.is_installed(store):
            return redirect(url_for("login"))
        result = None
        if request.method == "POST":
            if secrets.compare_digest(request.form.get("csrf", "").encode(), session["csrf"].encode()):
                chosen = request.form.getlist("optional")
                generated = installer.generate_secrets()
                os.environ["VAULT_KEY"] = generated["VAULT_KEY"]  # takes effect immediately; see template note on SECRET_KEY
                granted = installer.install(store, chosen)
                result = {"secrets": generated, "granted": granted}
        return render_template("install.html", required=installer.REQUIRED_PERMISSIONS,
                               optional=installer.OPTIONAL_PERMISSIONS, result=result)

    @app.get("/login")
    def login():
        return redirect(auth.start(session["sid"]))

    @app.get("/auth/callback")
    def callback():
        user = auth.finish(session["sid"], request.args.to_dict())
        if not user:
            return f"Sign-in refused. Your account needs the {ROLE} app role.", 403
        session["user"] = user
        return redirect(url_for("index"))

    @app.post("/logout")
    def logout():
        auth.forget(session["sid"])
        session.clear()
        return "Signed out."

    @app.get("/")
    def index():
        return render_template("index.html", printers=store.printers(), drivers=store.drivers(),
                               companions=store.companions(), jobs=jobs,
                               busy=any(j["running"] for j in jobs.values()))

    @app.post("/drivers")
    def upload_driver():
        f = request.files.get("driver")
        try:
            if not f or not f.filename:
                raise Invalid("Choose a zip file.")
            store.add_driver(f.filename, f.stream)
            store.audit(session["user"], "driver.add", f.filename)
            flash("Driver added.")
        except Invalid as e:
            flash(str(e))
        return redirect(url_for("index"))

    @app.post("/companions")
    def upload_companion():
        f = request.files.get("companion")
        try:
            if not f or not f.filename:
                raise Invalid("Choose a zip file.")
            store.add_companion(f.filename, f.stream, request.form.get("name", ""),
                                request.form.get("setup", ""), request.form.get("install_cmd", ""),
                                request.form.get("uninstall_cmd", ""), request.form.get("detect_path", ""))
            store.audit(session["user"], "companion.add", f.filename)
            flash("Companion app added.")
        except Invalid as e:
            flash(str(e))
        return redirect(url_for("index"))

    @app.route("/setup", methods=["GET", "POST"])
    def wizard():
        rows = session.get("wizard_rows") or [{}]
        target_type, group = session.get("wizard_target", "group"), session.get("wizard_group", "")
        if request.method == "POST":
            rows = [{"name": request.form.getlist("name")[i], "address": request.form.getlist("address")[i],
                    "driver": request.form.getlist("driver")[i]} for i in range(len(request.form.getlist("name")))]
            target_type, group = request.form.get("target_type", "group"), request.form.get("group", "")
            session["wizard_rows"], session["wizard_target"], session["wizard_group"] = rows, target_type, group
            if "add_row" in request.form and len(rows) < 5:
                rows.append({})
                session["wizard_rows"] = rows
            elif "finish" in request.form:
                token = auth.token(session["sid"])
                if not token:
                    session.pop("user")
                    return redirect(url_for("login"))
                made = []
                try:
                    for row in rows:
                        if not row.get("name") and not row.get("address"):
                            continue
                        form = {"name": row.get("name", ""), "address": row.get("address", ""),
                                "driver": row.get("driver", ""), "protocol": "raw", "port": "9100",
                                "intent": "required", "target_type": target_type,
                                "groups": group if target_type == "group" else ""}
                        printer = store.validate(form)
                        store.save_printer(printer)
                        store.audit(session["user"], "printer.save", printer)
                        made.append(printer["id"])
                    if not made:
                        raise Invalid("Add at least one printer.")
                    started = start_publish(made, lambda: token, session["user"])
                    session.pop("wizard_rows", None); session.pop("wizard_target", None); session.pop("wizard_group", None)
                    flash(f"Publishing {len(started)} printer(s).")
                    return redirect(url_for("index"))
                except Invalid as e:
                    flash(str(e))
        return render_template("wizard.html", rows=rows, drivers=store.drivers(),
                              target_type=target_type, group=group)

    @app.route("/printers/new", methods=["GET", "POST"], defaults={"printer_id": None})
    @app.route("/printers/<printer_id>", methods=["GET", "POST"])
    def edit(printer_id):
        current = store.printers().get(printer_id) if printer_id else None
        if printer_id and not current:
            abort(404)
        if request.method == "POST":
            if jobs.get(printer_id, {}).get("running"):
                flash("This printer is publishing. Try again when it finishes.")
                return redirect(url_for("index"))
            try:
                printer = store.validate(request.form, printer_id)
                store.save_printer(printer)
                store.audit(session["user"], "printer.save", printer)
                return redirect(url_for("review", printer_id=printer["id"]))
            except Invalid as e:
                flash(str(e))
                values = request.form
        else:
            values = dict(current or {"protocol": "raw", "port": 9100, "intent": "required", "target_type": "group",
                                      "name": request.args.get("name"), "address": request.args.get("address")})
            if current:
                def tristate(v):
                    return "1" if v is True else "0" if v is False else ""
                def preset_line(p):
                    return "|".join([p["name"], (p["duplex"] or "").lower(), tristate(p["color"]), tristate(p["collate"])])
                values.update(driver=f"{current['driver_id']}|{current['model']}",
                              subnets="\n".join(current["subnets"]), groups="\n".join(current["groups"]),
                              presets="\n".join(preset_line(p) for p in current.get("presets") or []))
        token = auth.token(session["sid"])
        try:
            filters = targets.list_filters(graph_factory(token)) if token else []
        except (Invalid, publisher.PublishError):
            filters = []  # filters are a nicety; a down Graph call should not block adding a printer
        return render_template("edit.html", v=values, drivers=store.drivers(), companions=store.companions(),
                              printer_id=printer_id, has_creds=printer_id and creds.has_saved(store, printer_id),
                              has_snmp=printer_id and creds.has_saved(store, printer_id, kind="snmp"),
                              cred_finding=printer_id and creds.finding(store, printer_id),
                              allow_cred_check=allow_cred_check, allow_ai_onboarding=allow_ai_onboarding, filters=filters)

    @app.get("/printers/<printer_id>/review")
    def review(printer_id):
        printer = store.printers().get(printer_id) or abort(404)
        return render_template("review.html", p=printer)

    def start_publish(printer_ids, token, user):
        """Publishes one after another in the background. Returns the ids actually started."""
        printers = store.printers()
        with running:
            todo = [i for i in dict.fromkeys(printer_ids) if i in printers and not jobs.get(i, {}).get("running")]
            for i in todo:
                jobs[i] = {"running": True, "status": "Queued", "error": False}

        def work():
            for i in todo:
                job, printer = jobs[i], store.printers()[i]
                try:
                    publisher.publish(graph_factory(token()), store, printer, lambda s: job.update(status=s))
                    store.audit(user, "printer.publish", printer)
                except Exception as e:  # shown to the admin, not swallowed
                    app.logger.exception("publish failed")
                    job.update(status=str(e), error=True)
                    store.audit(user, "printer.publish.failed", {"id": i, "error": str(e)})
                finally:
                    job["running"] = False

        threading.Thread(target=work, daemon=True).start()
        return todo

    @app.post("/printers/<printer_id>/publish")
    def publish(printer_id):
        store.printers().get(printer_id) or abort(404)
        token = auth.token(session["sid"])
        if not token:
            session.pop("user")
            return redirect(url_for("login"))
        start_publish([printer_id], lambda: token, session["user"])
        return redirect(url_for("index"))

    def api_publish(printer_ids, actor):
        if not allow_api_publish:
            raise api.Refused("Publishing by API key is off. An admin can publish in the web app.", 403)

        def token():  # fetched per printer so long batches do not expire
            value = auth.app_token()
            if not value:
                raise publisher.PublishError("Could not get an app token. Check the application permissions.")
            return value

        return start_publish(printer_ids, token, actor)

    api.register(app, store, jobs, api_publish, agent_url, allow_cred_check)

    def with_graph(action, fallback="index"):
        """Run a group action as the signed-in admin, showing Graph and input errors on the page."""
        token = auth.token(session["sid"])
        if not token:
            session.pop("user")
            return redirect(url_for("login"))
        try:
            return action(graph_factory(token))
        except (Invalid, publisher.PublishError) as e:
            flash(str(e))
            return redirect(url_for(fallback))

    @app.route("/groups", methods=["GET", "POST"])
    def groups_page():
        def action(graph):
            if request.method == "POST":
                made = groups.create(graph, group_prefix, request.form.get("name"), request.form.get("description", ""))
                store.audit(session["user"], "group.create", made["id"])
                return redirect(url_for("group_page", group_id=made["id"]))
            return render_template("groups.html", items=groups.listing(graph, group_prefix),
                                   printers=store.printers(), prefix=group_prefix,
                                   filters=targets.list_filters(graph))
        return with_graph(action, "groups_page" if request.method == "POST" else "index")

    @app.post("/filters")
    def create_filter():
        def action(graph):
            made = targets.create_filter(graph, request.form.get("name"), request.form.get("rule", ""))
            store.audit(session["user"], "filter.create", made["id"])
            flash(f"Filter '{made['displayName']}' created.")
            return redirect(url_for("groups_page"))
        return with_graph(action, "groups_page")

    @app.get("/groups/<group_id>")
    def group_page(group_id):
        return with_graph(lambda graph: render_template(
            "group.html", group=groups.get(graph, group_prefix, group_id),
            members=groups.members(graph, group_prefix, group_id), printers=store.printers()))

    @app.post("/groups/<group_id>/add")
    def group_add(group_id):
        def action(graph):
            names = [n.strip() for n in request.form.get("names", "").splitlines() if n.strip()]
            added, problems = groups.add(graph, group_prefix, group_id, request.form.get("kind"), names)
            store.audit(session["user"], "group.add", {"group": group_id, "names": names, "added": added})
            flash(f"Added {added}.")
            for problem in problems[:20]:
                flash(problem)
            return redirect(url_for("group_page", group_id=group_id))
        return with_graph(action)

    @app.post("/groups/<group_id>/remove")
    def group_remove(group_id):
        def action(graph):
            member = request.form.get("member", "")
            groups.remove(graph, group_prefix, group_id, member)
            store.audit(session["user"], "group.remove", {"group": group_id, "member": member})
            return redirect(url_for("group_page", group_id=group_id))
        return with_graph(action)

    @app.post("/groups/<group_id>/printers")
    def group_printers(group_id):
        def action(graph):
            name = groups.get(graph, group_prefix, group_id)["displayName"]
            n = groups.target(store, name, set(request.form.getlist("printer")),
                              lambda i: jobs.get(i, {}).get("running"))
            store.audit(session["user"], "group.target", {"group": name, "changed": n})
            flash(f"{n} printer(s) changed. Publish them to apply.")
            return redirect(url_for("index"))
        return with_graph(action)

    @app.post("/publish-changed")
    def publish_changed():
        token = auth.token(session["sid"])
        if not token:
            session.pop("user")
            return redirect(url_for("login"))
        todo = [i for i, p in store.printers().items() if not p["published"]]
        flash(f"Publishing {len(start_publish(todo, lambda: token, session['user']))} printer(s).")
        return redirect(url_for("index"))

    @app.get("/status")
    def status_page():
        return render_template("status.html", printers=store.printers(), status=store._read("status.json"))

    @app.get("/diagnostics")
    def diagnostics_page():
        token = auth.token(session["sid"])
        # Reflect the app's actual running config, not just raw env vars -- create_app() can be
        # handed these directly (as the demo and tests do) without the matching env var being set.
        env = {**os.environ, "ALLOW_AI_ONBOARDING": "true" if (allow_ai_onboarding and ai_api_key) else "false",
              "AI_API_KEY": ai_api_key or ""}
        checks = diagnostics.run(store, env, token_fn=(lambda: token) if token else None)
        return render_template("diagnostics.html", checks=checks)

    @app.get("/usage")
    def usage_page():
        rows = discovery.usage_rows(store)
        return render_template("usage.html", jobs=len(rows), by_user=discovery.usage_totals(rows, "user"),
                               by_printer=discovery.usage_totals(rows, "printer"))

    @app.get("/usage.csv")
    def usage_export():
        store.audit(session["user"], "usage.export", "")
        return discovery.usage_csv(discovery.usage_rows(store)), {
            "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": "attachment; filename=usage.csv"}

    @app.post("/printers/<printer_id>/check-default-creds")
    def check_creds(printer_id):
        printer = store.printers().get(printer_id) or abort(404)
        try:
            found = creds.check_default(store, printer, allow_cred_check)
            if found:
                flash(f"Default credentials work on {printer['name']} ({found[0]}/{found[1] or '(blank)'}). "
                      "Change them on the device, or save them below to manage it here.")
            else:
                flash(f"No default credentials worked on {printer['name']}.")
            store.audit(session["user"], "printer.cred_check", {"id": printer_id, "found": bool(found)})
        except (Invalid, creds.VaultDisabled) as e:
            flash(str(e))
        return redirect(url_for("edit", printer_id=printer_id))

    @app.post("/printers/<printer_id>/credentials")
    def save_creds(printer_id):
        printer = store.printers().get(printer_id) or abort(404)
        try:
            found = creds.finding(store, printer_id)
            user = request.form.get("user") or (found and "admin") or ""
            password = request.form.get("password", "")
            if not user:
                raise Invalid("Enter the user name.")
            creds.save(store, printer_id, user, password)
            store.audit(session["user"], "printer.credentials_saved", printer_id)  # never the password
            flash("Saved. Use \"Open web page\" to sign in automatically.")
        except (Invalid, creds.VaultDisabled) as e:
            flash(str(e))
        return redirect(url_for("edit", printer_id=printer_id))

    @app.post("/printers/<printer_id>/credentials/forget")
    def forget_creds(printer_id):
        store.printers().get(printer_id) or abort(404)
        creds.forget(store, printer_id)
        store.audit(session["user"], "printer.credentials_forgotten", printer_id)
        return redirect(url_for("edit", printer_id=printer_id))

    @app.post("/printers/<printer_id>/snmp-credentials")
    def save_snmp_creds(printer_id):
        store.printers().get(printer_id) or abort(404)
        try:
            community = request.form.get("community", "")
            if not community:
                raise Invalid("Enter the SNMP write community.")
            creds.save_snmp(store, printer_id, community)
            store.audit(session["user"], "printer.snmp_credentials_saved", printer_id)  # never the community
            flash("SNMP community saved. Bulk SNMP actions use it automatically.")
        except Invalid as e:
            flash(str(e))
        return redirect(url_for("edit", printer_id=printer_id))

    @app.post("/printers/<printer_id>/snmp-credentials/forget")
    def forget_snmp_creds(printer_id):
        store.printers().get(printer_id) or abort(404)
        creds.forget(store, printer_id, kind="snmp")
        store.audit(session["user"], "printer.snmp_credentials_forgotten", printer_id)
        return redirect(url_for("edit", printer_id=printer_id))

    @app.get("/printers/<printer_id>/console")
    def console_page(printer_id):
        printer = store.printers().get(printer_id) or abort(404)
        if not creds.read(store, printer_id):
            flash("Save credentials for this printer first.")
            return redirect(url_for("edit", printer_id=printer_id))
        return render_template("console.html", p=printer)

    @app.route("/printers/<printer_id>/console/<path:subpath>", methods=["GET", "POST"])
    @app.route("/printers/<printer_id>/console/", methods=["GET", "POST"], defaults={"subpath": ""})
    def console_proxy(printer_id, subpath):
        printer = store.printers().get(printer_id) or abort(404)
        saved = creds.read(store, printer_id)
        if not saved:
            abort(404)
        body, status, headers = console.proxy(printer, saved, subpath, request.method, request.get_data(),
                                               request.headers.items(), request.query_string)
        return body, status, headers

    @app.route("/printers/<printer_id>/ai-onboard", methods=["GET", "POST"])
    def ai_onboard_page(printer_id):
        printer = store.printers().get(printer_id) or abort(404)
        if not allow_ai_onboarding:
            flash("AI onboarding is off. Set ALLOW_AI_ONBOARDING and AI_API_KEY to turn it on.")
            return redirect(url_for("edit", printer_id=printer_id))
        saved = creds.read(store, printer_id)
        if not saved:
            flash("Save this printer's web login first -- the AI signs in with it, the same as the console proxy.")
            return redirect(url_for("edit", printer_id=printer_id))
        result = None
        if request.method == "POST":
            goal = (request.form.get("goal") or "").strip()
            if not goal:
                flash("Describe what you want configured.")
            else:
                fetch_fn = lambda url: console.fetch(url, saved)
                try:
                    result = ai_onboard.run(printer["address"], fetch_fn, goal, ai_api_key,
                                            llm_call=ai_llm_call or ai_onboard._default_llm_call)
                except Invalid as e:
                    result = {"transcript": [], "proposal": None, "done_reason": str(e)}
                store.audit(session["user"], "printer.ai_onboard_run", {"id": printer_id, "goal": goal, "transcript": result["transcript"]})
                if result["proposal"]:
                    ai_proposals[printer_id] = {"goal": goal, "proposal": result["proposal"]}
                else:
                    ai_proposals.pop(printer_id, None)
        return render_template("ai_onboard.html", p=printer, result=result, pending=ai_proposals.get(printer_id))

    @app.post("/printers/<printer_id>/ai-onboard/apply")
    def ai_onboard_apply(printer_id):
        printer = store.printers().get(printer_id) or abort(404)
        pending = ai_proposals.pop(printer_id, None)
        if not allow_ai_onboarding or not pending:
            flash("No pending AI proposal for this printer.")
            return redirect(url_for("ai_onboard_page", printer_id=printer_id))
        saved = creds.read(store, printer_id)
        submit_fn = lambda method, url, fields: console.submit(method, url, fields, saved)
        try:
            status, text = ai_onboard.apply_proposal(printer["address"], submit_fn, pending["proposal"])
            store.audit(session["user"], "printer.ai_onboard_apply", {"id": printer_id, "goal": pending["goal"],
                                                                        "fields": pending["proposal"]["fields"], "status": status})
            flash(f"Applied. The printer responded with status {status}.")
        except Invalid as e:
            flash(str(e))
        return redirect(url_for("ai_onboard_page", printer_id=printer_id))

    @app.post("/printers/<printer_id>/ai-onboard/discard")
    def ai_onboard_discard(printer_id):
        ai_proposals.pop(printer_id, None)
        return redirect(url_for("ai_onboard_page", printer_id=printer_id))

    @app.post("/bulk/snmp-config")
    def bulk_snmp():
        try:
            targets = request.form.getlist("printer")
            field, value = request.form.get("field"), request.form.get("value", "")
            community = request.form.get("community", "").strip()

            def setter(printer, oid, value, used_community):
                if printer.get("relay_via"):
                    return relay.run(store, printer["relay_via"], "snmp_set",
                                     {"address": printer["address"], "oid": oid, "value": value,
                                      "community": used_community}) == "True"
                query.snmp_set(printer["address"], oid, value, used_community)
                return True

            results = query.bulk_set(store.printers(), targets, field, value, community,
                                     saved_community=lambda pid: creds.read_snmp(store, pid), setter=setter)
            store.audit(session["user"], "printer.bulk_config", {"field": field, "results": results})
            flash(f"{sum(results.values())} of {len(targets)} printer(s) updated.")
            for name, ok in results.items():
                if not ok:
                    flash(f"Failed: {name}")
        except Invalid as e:
            flash(str(e))
        return redirect(url_for("index"))

    @app.get("/printers/<printer_id>/cups.sh")
    def cups_script(printer_id):
        printer = store.printers().get(printer_id) or abort(404)
        return cups.script(printer), {"Content-Type": "text/x-shellscript; charset=utf-8",
                                      "Content-Disposition": "attachment; filename=printer.sh"}

    @app.route("/keys", methods=["GET", "POST"])
    def keys_page():
        new_key = None
        if request.method == "POST":
            try:
                scopes = request.form.getlist("scope")
                new_key = keys.create(store, request.form.get("name"), scopes, request.form.get("days", ""))
                store.audit(session["user"], "key.create", {"name": request.form["name"], "scopes": scopes})
            except Invalid as e:
                flash(str(e))
        response = app.make_response(render_template("keys.html", items=keys.listing(store),
                                                     scopes=keys.SCOPES, new_key=new_key))
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.post("/keys/<key_id>/revoke")
    def key_revoke(key_id):
        keys.revoke(store, key_id)
        store.audit(session["user"], "key.revoke", key_id)
        return redirect(url_for("keys_page"))

    @app.post("/printers/<printer_id>/query")
    def query_printer(printer_id):
        printer = store.printers().get(printer_id) or abort(404)
        community = creds.read_snmp(store, printer_id)
        if printer.get("relay_via"):
            try:
                target = 515 if printer["protocol"] == "lpr" else printer["port"]
                reachable = relay.run(store, printer["relay_via"], "tcp_check",
                                      {"address": printer["address"], "port": target})
                description = relay.run(store, printer["relay_via"], "snmp_get",
                                        {"address": printer["address"], "oid": query.OIDS["description"],
                                         "community": community or "public"})
                flash(f"{printer['name']} (via {printer['relay_via']}): port {target} "
                      f"{'open' if reachable == 'True' else 'not reachable from that on-site agent'}. "
                      f"Reports: {description or 'no SNMP answer'}")
            except Invalid as e:
                flash(str(e))
            return redirect(url_for("index"))
        r = query.query(printer, saved_community=community)
        flash(f"{printer['name']}: port {r['port']} {'open' if r['reachable'] else 'not reachable from this server'}. "
              f"Reports: {r['description'] or r['system'] or 'no SNMP answer'}"
              + (f", serial {r['serial']}" if r["serial"] else ""))
        return redirect(url_for("index"))

    @app.post("/import")
    def import_printers():
        f = request.files.get("csv")
        if any(j["running"] for j in jobs.values()):
            flash("Wait for publishing to finish, then import.")
            return redirect(url_for("index"))
        try:
            if not f or not f.filename:
                raise Invalid("Choose a CSV file.")
            saved, problems = store.import_csv(f.stream.read(1_000_000).decode("utf-8-sig"))
            store.audit(session["user"], "printer.import", {"file": f.filename, "saved": saved})
            flash(f"Imported {saved} printer(s). Review each one and publish.")
            for problem in problems[:20]:
                flash(problem)
        except (Invalid, UnicodeDecodeError) as e:
            flash(str(e))
        return redirect(url_for("index"))

    @app.post("/printers/<printer_id>/delete")
    def delete(printer_id):
        if jobs.get(printer_id, {}).get("running"):
            flash("This printer is publishing. Try again when it finishes.")
        else:
            store.delete_printer(printer_id)
            store.audit(session["user"], "printer.delete", printer_id)
            flash("Removed from this tool. The Intune app and installed printers were not touched.")
        return redirect(url_for("index"))

    discovery_job = {"running": False, "status": "", "error": False}

    @app.get("/api/agent/config")
    def agent_config():
        s = discovery.settings(store)
        out = {k: s[k] for k in ("enabled", "inventory", "scan", "usage", "interval_hours", "community", "subnets")}
        # Only the named devices scan, so usage can run on every PC without every PC scanning.
        device = request.args.get("device", "").lower()
        out["scan"] = s["scan"] and device in [n.lower() for n in s["scanners"]]
        return out

    @app.post("/api/agent/report")
    def agent_report():
        if not discovery.settings(store)["enabled"]:
            abort(403)
        try:
            discovery.record(store, request.get_json(silent=True))
        except Invalid as e:
            return {"error": str(e)}, 400
        return {}, 204

    @app.get("/api/agent/relay/claim")
    def relay_claim():
        if not discovery.settings(store)["enabled"]:
            abort(403)
        return relay.claim(store, request.args.get("device", "")) or {}

    @app.post("/api/agent/relay/<job_id>/complete")
    def relay_complete(job_id):
        body = request.get_json(silent=True) or {}
        relay.complete(store, job_id, result=body.get("result"), error=body.get("error"))
        return {}, 204

    @app.get("/discovery")
    def discovery_page():
        found, installed = discovery.view(store)
        return render_template("discovery.html", s=discovery.settings(store), found=found,
                               installed=installed, job=discovery_job)

    @app.post("/discovery")
    def discovery_save():
        try:
            changes = discovery.from_form(request.form)
            discovery.save(store, **changes)
            store.audit(session["user"], "discovery.save", changes)
            flash("Saved.")
        except Invalid as e:
            flash(str(e))
        return redirect(url_for("discovery_page"))

    @app.post("/discovery/publish")
    def discovery_publish():
        if not agent_url.startswith("https://"):
            flash("Devices must reach this app over HTTPS. Set BASE_URL to an https address they can open.")
            return redirect(url_for("discovery_page"))
        token = auth.token(session["sid"])
        if not token:
            session.pop("user")
            return redirect(url_for("login"))
        user = session["user"]
        with running:
            if discovery_job["running"]:
                return redirect(url_for("discovery_page"))
            discovery_job.update(running=True, status="Starting", error=False)

        def work():
            try:
                discovery.publish(graph_factory(token), store, agent_url.rstrip("/"),
                                  lambda s: discovery_job.update(status=s))
                store.audit(user, "discovery.publish", "")
            except Exception as e:
                app.logger.exception("agent publish failed")
                discovery_job.update(status=str(e), error=True)
            finally:
                discovery_job["running"] = False

        threading.Thread(target=work, daemon=True).start()
        return redirect(url_for("discovery_page"))

    @app.post("/discovery/ignore")
    def discovery_ignore():
        discovery.ignore(store, request.form.get("address", ""))
        return redirect(url_for("discovery_page"))

    return app


def from_env():
    env = os.environ
    base = env["BASE_URL"]
    data_dir = env.get("DATA_DIR", "/data")
    minutes = int(env.get("MONITOR_MINUTES") or 0)
    auth = EntraAuth(env["TENANT_ID"], env["CLIENT_ID"], env["CLIENT_SECRET"], base)
    if minutes > 0:
        monitor.start(Store(data_dir), minutes, env.get("ALERT_WEBHOOK_URL"), int(env.get("SUPPLY_ALERT_PERCENT") or 10))
    if env.get("SCAN_ENABLED", "").lower() == "true":
        scanmanager.start(int(env.get("SCAN_SMTP_PORT") or 2525), auth.app_token, host=env.get("SCAN_SMTP_HOST") or "0.0.0.0")
    return create_app(data_dir, auth,
                      env["SECRET_KEY"], secure_cookies=base.startswith("https://"), agent_url=base,
                      allow_api_publish=env.get("ALLOW_API_PUBLISH", "").lower() == "true",
                      group_prefix=env.get("GROUP_PREFIX") or "SG-Print-",
                      allow_cred_check=env.get("ALLOW_CRED_CHECK", "").lower() == "true",
                      allow_ai_onboarding=env.get("ALLOW_AI_ONBOARDING", "").lower() == "true" and bool(env.get("AI_API_KEY")),
                      ai_api_key=env.get("AI_API_KEY"))
