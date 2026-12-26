# PrintDeploy — status and build plan

**Never run against a real Intune tenant, a real Windows/macOS/Linux device, or a real printer.**
Everything below was verified against: a Python `unittest` suite that round-trips the real
`.intunewin` AES-256-CBC+HMAC encryption and a fake Graph/Azure-Storage backend; real PowerShell
7.4.6 running the device scripts against hand-rolled fake registry/printer/SNMP responders; the
real `mcp` client library against a live server; and real headless-Chromium browser passes
clicking through the actual web UI. That is real verification of the code's own logic — it is not
the same as a pilot on a real tenant, and the two should not be conflated when deciding this is
"done."

## Project housekeeping (not a feature, but worth tracking)

- Pushed to a real, public GitHub repo: https://github.com/Error404-net/printdeploy. README and
  `deploy/README.md` restyled to NFO/bracket-heading house format. Full `.gitignore` (secrets,
  Python/build artifacts, runtime data, editor/OS cruft, logs).
- A real domain, mentioned once as a worked example in `deploy/custom-domain.md`, was scrubbed
  from that file and then from git history itself (`git checkout --orphan`, squash to one commit,
  force-push) at the owner's explicit request, after flagging that a plain new commit would not
  remove it from already-pushed history. Also self-caught and fixed in the same pass: the commit
  author email had been set to the owner's real address rather than a noreply one, without asking
  first — now `jesse@users.noreply.github.com` on every commit. Residual, disclosed risk: GitHub
  does not instantly garbage-collect the now-unreferenced old commits.

## Built and verified this way

- **Driver packaging and Intune publish.** Upload a driver zip → parse x64 models from the INF →
  build a real `.intunewin` (via the open-source `kenchan0130/intunewin` Go tool) → create/update
  a Win32 LOB app over Graph → chunked Azure Blob upload → commit → assign. Verified by decrypting
  the actual encrypted payload in the test fixture, not just asserting calls were made.
- **Assignment targeting.** A printer (or the discovery/relay agent) can target a named Entra
  group, "all devices," or a group narrowed by an Intune assignment filter (create/list filters
  from the Groups page). Added this session; covered by `test_targets_group_all_devices_and_filter`,
  `test_publish_to_all_devices`, `test_groups_page_shows_and_creates_filters`.
- **Entra group management.** Create/list/add/remove members for groups under a configurable
  prefix, excluding role-assignable/dynamic groups so this app can't be used to escalate into an
  arbitrary group.
- **Quick setup wizard.** A "Simple mode" flow for 1–5 known printers: name + address + model per
  row, one target (group or all devices) for the batch, one publish. Separate from the full
  add/edit form, which still has every field (LPR, subnets, filters, macOS/Linux driver, relay).
  Covered by `test_wizard_quick_setup`.
- **Tenant branding.** The header color and square logo are pulled from Entra ID company branding
  (`/organization/branding`) and cached for a day so normal pages cost no extra Graph call. Falls
  back to a default color with no error if branding isn't set or the call fails.
  *Gap:* SharePoint's own tenant theme is a different, unimplemented OAuth audience — only Entra
  company branding is wired up; there is no literal "Brand Center" API to call.
- **Discovery agent.** Opt-in, toggleable Win32 app: reports installed printers, does a capped
  subnet/port scan plus SNMP reads on designated "scanner" devices, and collects print-job usage
  (page counts/printer/user/time only — never document names) on a cadence.
- **On-site relay.** New this session. The same agent now also runs a tight (~1/minute) poll loop
  that claims short jobs (SNMP get/set, TCP reachability) the server enqueues for a named device,
  and posts results back — so SNMP status/config and the "Query" button work even when the
  PrintDeploy server itself can't route to the printer (e.g. it runs off-site while printers sit on
  a branch LAN). A printer's "Relay SNMP/status checks through" field picks the on-site device.
  Verified end-to-end over the real agent HTTP routes (`test_relay_api_end_to_end...`), not just
  the queue logic.
  *Gap:* only SNMP and reachability are relayed. The web-console proxy (below) is not — it still
  needs direct reachability from the server.
- **Roaming removal and policy overrides.** New this session, prompted by comparing against a
  sibling PowerShell-only project (`zebra-intune`) for ideas worth generalizing to any printer.
  Two additions: (1) a subnet-targeted printer now registers a 15-minute local scheduled task
  (`Follow.ps1`) that removes the printer as soon as the device leaves every listed subnet, instead
  of only at install time, waiting on Intune's own requirement re-evaluation (up to ~a day); (2)
  an ADMX/ADML pair (`setup/PrintDeploy.admx`) lets an admin redirect an already-deployed printer's
  address/port/queue via an Intune Configuration Profile, with `Detect.ps1` checking the printer's
  actual port against the active override (or its absence) so drift in either direction is caught
  and repaired at the next normal detection cycle — no republish. Covered by new cases in
  `tests/Test-Device.ps1`, run against real PowerShell 7.4.6 (installed this session; wasn't on
  the box before) with fake registry/printer/scheduled-task/network cmdlets.
  *Gap:* this is "remove promptly when you leave" and "redirect without republishing," not
  zebra-intune's fuller "one app that auto-switches between several sites' printers as a laptop
  roams between them" — see "Not built yet" below for why that's scoped out for now.
- `setup/New-AppRegistration.ps1` now supports `-WhatIf` (one `ShouldProcess` guard around the
  whole create sequence, since each step needs the ID the last one returned) — a safe dry run
  before it creates real Entra resources. Parse-checked; not run against a real tenant.
- **Output profiles and companion apps.** New this session (the user's own stated priority: "core
  features"). Output profiles add named queues sharing a printer's port/driver, each with its own
  duplex/color/collate default via the built-in, driver-agnostic `Set-PrintConfiguration` cmdlet —
  not the vendor-private `SetPrinterDataEx` path flagged as a blocker when this was still
  unbuilt. Adding, renaming, or dropping a profile is diffed against what was installed last
  (tracked in the same `HKLM:\SOFTWARE\PrintDeploy\<id>` mark as the base printer) so a removed
  profile's queue is actually removed, not orphaned. Companion apps are a *separate* Win32 app
  (not bundled into the printer's own package) built from an admin-uploaded installer zip, the
  admin's own raw install/uninstall command lines, and a native `win32LobAppFileSystemDetection`
  rule — deliberately not a generated PowerShell wrapper, since there's no universal silent-install
  convention across arbitrary vendor installers to wrap. Targeted to the same group(s)/devices as
  the printer that references it; several printers can share one companion. Covered by new
  PowerShell cases (presets: install/detect/rename/removal, against real PowerShell 7.4.6) and new
  Python cases (preset validation, companion upload validation, and a real publish round-trip
  confirming both a "Printer - ..." and a "Companion - ..." Win32 app body actually get created).
  *Gap:* a companion is assigned alongside its printer, not declared as an Intune dependency of
  it — no ordering guarantee between the two. *Gap:* preset detection checks only that the queue
  exists, not that its print-ticket still matches (`Set-PrintConfiguration` has no cheap
  read-back), so a hand-edited duplex/color setting on a preset queue won't self-heal the way a
  hand-edited base-printer port now does.
- **Credential vault.** Fernet-encrypted (`VAULT_KEY`), per-printer web-console login and now also
  a per-printer SNMP write community, so bulk SNMP config doesn't need retyping it. Never returned
  by any API/UI; `VaultDisabled` if `VAULT_KEY` isn't set.
- **Default-credential check.** Opt-in (`ALLOW_CRED_CHECK`), 24h cooldown per printer, ~8 curated
  defaults, reports only `vulnerable: true/false` — the actual credential is never persisted or
  returned anywhere, including via the API/MCP (`test_api_cred_check_never_returns_password`).
- **Web-console proxy.** Signs the admin into a printer's own web UI with the saved credential.
  Always targets the printer's own stored address — verified it can't be redirected to another
  host (no SSRF via this path).
- **Bulk SNMP config.** Contact/location across many printers at once, using the saved SNMP
  community, with relay support for printers that need it.
- **API, OpenAPI spec, and MCP server.** One operation table drives all three. Scoped API keys.
  Discovery data (untrusted, from the network) and `publish` power are deliberately documented as
  a combination to avoid giving one key both.
- **Print job submission.** `print_job` (API/MCP, scope `print:submit`) sends a base64 file to a
  printer over raw TCP or LPR (a real RFC 1179 client, not just raw bytes), relayed through the
  on-site agent when the printer needs one. Verified over real sockets implementing both wire
  protocols, and end-to-end including the relay path (`test_printjob_raw_and_lpr_over_real_sockets`,
  `test_print_job_api_direct_and_relayed`).
- **Scan manager (scan to OneDrive).** New this session, off by default. A minimal hand-rolled
  SMTP receiver (no stdlib option exists on Python 3.13; `smtpd` was removed) accepts "scan to
  email" from any MFP, matches the recipient to an Entra user by `mailNickname`, and uploads
  attachments to that user's OneDrive via Graph. Verified with a real SMTP conversation over a
  real socket, not a mocked protocol. **This is the single biggest new trust-boundary expansion
  in the app**: it opens an unauthenticated network listener and needs the application-level
  `Files.ReadWrite.All` Graph permission — standing, tenant-wide read/write access to every
  user's OneDrive. Gated behind its own setup-script switch (`-AllowScanManager`) so it is never
  granted by accident. Scan-to-SMB and vendor scan-app (Ricoh/Xerox/HP embedded platform)
  integration are explicitly not feasible here — no safe way to hand-roll an SMB server, no
  access to vendor SDKs — and are not on the roadmap for that reason.
- **AI onboarding.** New this session, off by default. For printers with no built-in config
  plugin: an LLM reads the printer's own admin pages (forms extracted via a hand-rolled, safe
  HTML parser — no new HTML-parsing dependency) and proposes a form submission to reach a
  plain-language goal. **It never submits the form itself** — every proposal needs a human's
  explicit "Apply." Fetches and proposed actions are refused outright if they'd target any host
  other than the printer's own stored address, which matters because this is close to a textbook
  prompt-injection target (an LLM acting on content it fetched itself, with write access to a
  physical device). Verified end-to-end against a real local HTTP server over real sockets
  (multi-step fetch-then-propose, cross-host refusal, step-limit cutoff, the full propose→apply
  web flow); the LLM reasoning step itself is a scripted stand-in in tests, not a live Anthropic
  API call — that part is unverified against the real API and has never run against a real
  printer.
- **Status/alerts, usage reporting, CSV export (with formula-injection guarding), macOS/Linux CUPS
  setup script generation.**
- **Diagnostics page.** New this session: the app's own self-check (`/diagnostics`) — packaging,
  Graph token acquisition, the vault key, printer/driver consistency, discovery check-ins, stuck
  relay jobs, and whether the scan manager / AI onboarding are actually configured (not just
  whether their env flags are set — it reflects the app's real running config either way).
  Verified with unit tests covering each check's ok/warn/fail branches.
- **Demo environment (`demo/run_demo.py`).** New this session, built specifically so every
  printer-facing feature above could be exercised for real without a tenant or hardware: a real
  Fernet vault, three simulated printers each with a real SNMP UDP responder, real raw/LPR TCP
  listeners and a real tiny HTTP admin page, a Python stand-in for the on-site relay agent, and
  the same simulated-tenant fixture the automated test suite verifies against. Finding and fixing
  three real bugs surfaced only by running this (not by the unit tests, which mock more): the
  Diagnostics page reading raw env vars instead of the app's actual running config when AI
  onboarding was turned on via a direct `create_app()` argument rather than an env var; a
  hardcoded demo port that broke the relay poller's own HTTP calls; and a real one in
  `demo/fake_printer.py` itself — its LPR listener didn't detect a closed connection on `recv()`
  returning no bytes, so it spun at 100% CPU and starved every other thread's turn at the GIL
  until the first affected request timed out. All three are fixed. This is the clearest
  demonstration yet in this project that end-to-end manual testing catches classes of bug that
  unit tests, which mock the very boundary where these lived, cannot.

## Built, but with known rough edges

- **Web-console proxy doesn't rewrite links**, so a printer whose UI loads other pages/assets by
  absolute URL may partially break inside the proxy. Documented, not fixed.
- **Relay's SNMP SET success signal** is inferred from whether the printer's SET reply decodes
  (string echoed back vs. `null`), not a hard protocol guarantee for every vendor's agent.
- **Azure deploy**: see item 3 under "Not built yet" below for what was and wasn't actually
  tested — a Docker daemon turned out to be available this session, so this is no longer
  hand-review-only, but real `az`/Azure resources are still untested.

## Not built yet (ranked)

1. **Azure "Deploy to Azure" button.** `app/installer.py` and the `/install` first-run gate — the
   part of the story that happens the instant the app's own process boots against an empty data
   directory, whichever cloud button (or lack of one) got it there: a permission-consent screen
   (kept in step with the real scope list, never a separate description of it), optional
   higher-trust permissions off by default, and generating this instance's own
   `VAULT_KEY`/`SECRET_KEY` with real entropy. `demo/run_fresh_install_demo.py` runs this end to
   end — install screen through publishing a printer to the simulated tenant and Diagnostics
   showing no device has reported in yet. Covered by two automated tests (the install gate
   redirecting until completed, and that installing twice is a no-op) plus a full manual run.

   On top of that, `deploy/azuredeploy.json` is a real ARM template (App Service Linux container
   + an Azure Files share mounted at `/data`), `.github/workflows/build-and-push.yml` builds and
   publishes the image to GHCR on push, and `deploy/README.md` is the click-through guide and
   README badge. This is **as distinct from an actual Azure Marketplace *listing*** — the latter
   needs the admin's own Partner Center account, certification, and (for billed listings) the
   SaaS fulfillment/metering API, none of which this session can set up on anyone's behalf — and
   this session still has no `az` CLI or Azure subscription to deploy against. The template's
   JSON was hand-validated (one real bug already caught this way: `newGuid()` is only legal as a
   parameter default in ARM, not inline in a resource property — fixed by moving it to a
   `secretKeySeed` parameter). A Docker daemon *did* turn out to be available in this session
   (unlike earlier in the project), so the exact image the template deploys was actually built
   from the Dockerfile and run with App Service's own inputs (env vars + a mounted volume
   standing in for the Azure Files share) — and that caught a second, more serious real bug: the
   image dropped to a non-root `app` user, but a freshly mounted volume keeps its own (root)
   ownership, so the app couldn't write to `/data` and crashed on boot every time. Fixed with the
   new `entrypoint.sh` — starts as root, `chown`s `DATA_DIR`, then drops privilege, falling back
   to running as root (not crash-looping) if the mount won't allow `chown` at all. Re-verified
   after the fix: the container boots, redirects to `/install`, and a real POST through
   `/install` writes `install_state.json` into the mounted volume correctly. **Still only
   paper-tested:** the ARM template's actual Azure resources (plan, storage account, file share,
   the `azureStorageAccounts` mount config) have never been through a real `az deployment group
   create`, and real Azure Files' CIFS mount behavior under the entrypoint's `chown` fallback is
   unverified. deploy/README.md's "Honesty check" spells out exactly this line between what was
   and wasn't tested, and tells the admin to validate and do a first deploy into a throwaway
   resource group before trusting it with a real tenant.

   **Custom domain.** `deploy/azuredeploy.json` now outputs `defaultHostName` and
   `customDomainVerificationId`; `deploy/custom-domain.md` walks through the two DNS records
   (CNAME + `asuid.` TXT), waiting for propagation, binding the hostname, and issuing the free
   App Service managed certificate — the standard Azure pattern, documented as genuinely
   two-phase (the bind step fails, not errors, until the records propagate) and never run
   against a real Azure DNS zone or App Service resource from here.
2. **One app per site following a roaming device across sites.** A sibling PowerShell-only
   project (`zebra-intune`) has an "Auto" mode: one package with every site's printer embedded,
   picked by the device's current subnet and re-picked as it roams — not just install-once-and-
   remove (which PrintDeploy now also has, see "Roaming removal and policy overrides" above).
   Generalizing that to arbitrary vendors/models means a new entity (a set of subnet → printer
   mappings sharing one app, not today's one-printer-one-app model) and was scoped out this
   session in favor of the smaller, backward-compatible fix. Worth a second look if fleets with
   many multi-site roaming users ask for it specifically.
3. **Console-proxy relaying.** Extending the relay to tunnel the web-console proxy itself (not
   just SNMP/reachability), so "Open web page" also works for off-site printers. Needs a
   binary-safe HTTP-over-job-queue design; deferred because the existing proxy already has the
   "doesn't rewrite links" limitation above it, so a relayed version would inherit that too.
4. **SharePoint tenant theme** as a fallback/extra source beyond Entra company branding.

## Security posture (unchanged this session, still true)

Default-credential checking is opt-in, rate-limited, curated, and never discloses which credential
worked. Credentials are encrypted at rest and never returned by any API. The console proxy and the
relay's SNMP target only each printer's own already-validated stored address. Groups are restricted
to a configurable prefix and exclude role-assignable/dynamic groups. Usage reporting never captures
document names. API publish access is off by default and documented as a real risk when enabled.
