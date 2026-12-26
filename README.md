```
┌──────────────────────────────────────────────────────────────────────────┐
│  P R I N T D E P L O Y                                                   │
│  network printer deploy + manage :: via Microsoft Intune                 │
└──────────────────────────────────────────────────────────────────────────┘
```

```
┌─ RELEASE INFO ─────────────────────────────────────────────────────────┐
│ TYPE      self-hosted web app                                          │
│ TARGET    Microsoft Intune, Win32 app deploy                           │
│ STATUS    first version -- not yet run against a real Intune tenant    │
│ STACK     Python / Flask, Docker                                       │
└──────────────────────────────────────────────────────────────────────────┘
```

PrintDeploy publishes network printers to Intune. Upload a driver. Describe a
printer. Pick Entra groups. The app builds the package, uploads it, and
assigns it. Devices get printers from Intune. Only the optional Discovery
agent contacts this app directly.

## [ SET UP ]
1. On an admin PC, run:
   ```
   Install-Module Microsoft.Graph -Scope CurrentUser
   .\setup\New-AppRegistration.ps1 -BaseUrl http://localhost:8080
   ```
2. Put the printed values into `.env` (see `.env.example`).
3. Assign yourself the **Printer admin** role. The script output says where.
4. Run `docker compose up -d --build`, then open `BASE_URL`.

You also need Intune permissions to manage apps. Publishing runs as the
signed-in admin, with their own rights, not the app's.

On first start against an empty data directory, every page redirects to
**/install**. This one-time screen lists the exact Graph permissions it is
about to ask your tenant admin for, and lets you opt into higher-trust
standing permissions (off by default). It also generates this instance's own
`VAULT_KEY` and `SECRET_KEY`, with real entropy. Save both into your
environment before the next restart, the same as any other deployment
secret. This replaces hand-generating a Fernet key and editing `.env` by
hand. `New-AppRegistration.ps1` still creates the Entra app registration
itself; `/install` only runs after that.

## [ DEPLOY TO AZURE ]
`deploy/README.md` walks through a one-click path: fork, push (a GitHub
Action builds and publishes the container image), click a "Deploy to Azure"
button, paste in three values from `New-AppRegistration.ps1`. This
provisions an App Service Linux container plus an Azure Files share mounted
at `/data`.

The template's JSON is hand-validated. The exact container it deploys has
been built and run locally with App Service's own inputs, which caught and
fixed one real boot bug (see `deploy/README.md`'s "Honesty check"). The ARM
resources themselves have not been through a real `az deployment` yet --
read that section before trusting this with a real tenant.

## [ TRY IT WITHOUT A TENANT OR A PRINTER ]
Run `python3 demo/run_demo.py`. This starts the real app against a
simulated Intune tenant and three simulated printers: real SNMP, raw, and
LPR sockets, and a real small admin web page, not mocks. No Azure account,
no Windows device, no physical printer is needed. It prints a URL and a
checklist: quick setup, groups and filters, querying a printer, the
default-credential check, the on-site relay, AI onboarding (with a scripted
stand-in for the LLM, so no API key is needed), printing a test job, and the
app's own Diagnostics page. See `demo/run_demo.py`'s module docstring for
exactly what it covers and what it leaves out.

Run `python3 demo/run_fresh_install_demo.py` to see the other half of the
story: a completely empty instance. It goes from the first-run
permission-consent screen through secret generation, sign-in, Quick setup,
and publishing to the simulated tenant, ending at Diagnostics honestly
reporting that no device has checked in yet. It does not simulate the
cloud-marketplace "Deploy" button or its infrastructure provisioning -- this
environment has no Docker daemon or `az`/`bicep` CLI available when that
part was built. It starts from the moment the app's own process boots,
which stays the same regardless of what triggered that boot. See
`STATUS.md` for the exact list of what this leaves unbuilt.

## [ USE ]
1. Zip a driver folder (`.inf`, `.cat`, files) and upload it.
2. Add a printer: name, model, address, protocol, groups, optional subnets.
3. Review, then click **Publish to Intune**. Editing and publishing again
   updates the same app; it does not create a second one.

## [ OUTPUT PROFILES AND COMPANION APPS ]
- **Output profiles** add named queues sharing one printer's port and driver,
  each with its own duplex/color/collate default (via the built-in
  `Set-PrintConfiguration`, so it works across driver families, not just one
  vendor's) -- the same idea as a Fiery/EFI "Draft B/W" or "Letterhead
  Duplex" icon. One per line on the printer form: `name|duplex|color|collate`
  -- duplex is `simplex`, `duplex`, `duplex-short`, or blank to leave the
  driver's own default; color/collate are `1`, `0`, or blank. Renaming or
  removing a profile removes its queue on the next publish; it is not left
  behind.
- **Companion apps** install a second, unrelated vendor app (a status
  monitor, a forms tool) alongside the printer, as its own separate Win32
  app targeting the same group(s)/devices -- not bundled inside the
  printer's own package. Upload the installer as a zip from the Printers
  page, plus its silent install/uninstall command lines and a full path
  that only exists after a successful install (Intune's own file-detection
  rule checks it; PrintDeploy does not inspect the installer itself). Pick
  it on the printer's edit page. Several printers can share one companion.
  *Gap:* installed independently, not as a declared Intune dependency of the
  printer app -- both are targeted together, but there is no ordering
  guarantee between them.

## [ QUERY AND IMPORT ]
- **Query** checks that the print port answers, then reads model and serial
  over SNMP v1. This needs the container to reach the printer directly
  (TCP print port, UDP 161) -- a cloud-hosted copy needs a VPN or private
  network to your sites.
- **Import** takes a CSV with `name,address,model`, plus the optional
  columns `protocol,port,queue,groups,subnets,intent`. Export from your
  print management tool and rename the columns. A matching name updates
  that printer instead of creating a new one.
- There are no direct connectors to vendor print management products yet.

## [ DISCOVERY -- OFF BY DEFAULT ]
Open **Discovery**, choose what to collect, name a device group, and publish
the agent. Devices must reach `BASE_URL` over HTTPS, and
`<BASE_URL>/auth/callback` must be the registered redirect URI. An internal
reverse proxy is enough for this.

- **Installed printers:** local and TCP printers, plus the shared
  connections of signed-in users.
- **Network scan:** each agent device scans at most its own /24, on ports
  9100, 515, and 631. It asks responders for model, serial, page count, and
  first supply level over SNMP, and reads the web page title. It never
  signs in to a printer.
- **Tell your security team first.** Endpoint protection may flag a scan.
  Use a few always-on devices for this, not every machine.
- Turning Discovery off stops collection at the next hourly check. To
  remove the agent, uninstall the "PrintDeploy Discovery" app in Intune.
- Agents share one reporting token, readable by local administrators.
  Treat findings as unverified for that reason. To replace the token,
  delete `token` in `/data/discovery.json` and publish the agent again.

## [ API AND MCP ]
Create a key under **API keys**. Give it only the scopes it needs. Keys
expire.

    curl -H "Authorization: Bearer $KEY" https://<your-host>/api/v1/printers
    claude mcp add --transport http printdeploy https://<your-host>/mcp \
      --header "Authorization: Bearer $KEY"

- The spec is at `/api/v1/openapi.json`. `POST /api/v1/printers/bulk` adds
  or updates up to 500 printers by name.
- By default, a key can only prepare changes; an admin publishes them in the
  web app. To publish by key instead, run the setup script with
  `-AllowApiPublish` and set `ALLOW_API_PUBLISH=true`. This gives the
  container standing rights over Intune apps. Protect it accordingly.
- Discovery findings contain text supplied by network devices. Do not give
  one API key both `discovery:read` and `publish` scopes -- a hostile device
  name could try to steer that key's own next action.
- MCP clients must send a fixed bearer header. OAuth sign-in for MCP is not
  implemented.
- `print_job` (scope `print:submit`) sends a base64 file to a printer: raw
  (port 9100) or LPR, matching how the printer is configured, relayed
  through its on-site agent if it has one. Capped at 25 MB, or 3 MB if
  relayed. This sends a real job to a real printer -- scope the key to
  match.

## [ GROUPS ]
**Groups** creates Entra security groups, adds users, devices, or nested
groups, and picks which printers each group gets. Group membership changes
take effect immediately, as the signed-in admin. Printer targeting applies
at the next publish.

- Only groups starting with `GROUP_PREFIX` can be edited here, and never a
  role-assignable or dynamic group. Do not reuse a prefix that also matches
  groups used for anything besides printing.
- Admins also need the directory rights to manage these groups, for example
  Groups Administrator.
- API keys and MCP cannot change groups.
- An existing install must run the setup script again, or add the new
  permissions and re-consent, before this works.

## [ TARGETING -- GROUPS, ALL DEVICES, OR A FILTER ]
Each printer picks **who gets it**: one or more Entra groups, or **all
devices**. Either choice can be narrowed with an Intune **assignment
filter** (manage filters from the Groups page) -- for example, only devices
matching `(device.model -eq "ZT411")`, included or excluded. This needs the
`DeviceManagementConfiguration.ReadWrite.All` permission. An existing
install must add it and re-consent: run `setup/New-AppRegistration.ps1`
again, or add the permission and consent directly in Entra.

## [ ROAMING AND POLICY OVERRIDES ]
Two ways to keep a printer right without republishing its app:

- **Leaves the subnet, loses the printer.** A printer with subnets set gets
  a local, 15-minute check on the device, not just the one-time install
  check. It removes the printer as soon as the device is no longer on any
  listed subnet, rather than waiting on Intune's own detection cycle (which
  can take up to a day).
- **Policy overrides** redirect an already-deployed printer to a new
  address, port, or LPR queue with no repackage or re-upload. Import
  `setup/PrintDeploy.admx` (and `setup/en-US/PrintDeploy.adml`) into Intune
  (Devices > Configuration > Import ADMX), then build a profile from the
  "PrintDeploy" category's "Printer address overrides" list. Each entry's
  value name is the printer's id (from its edit page URL); the value is
  `address` or `address,port` (raw) or `address,queue` (LPR). Devices pick
  it up at their next detection cycle, same as any other profile.

## [ QUICK SETUP ]
**Quick setup** is a short wizard for the common case: 1 to 5 already-known
printers, one target (a group or all devices), one publish. Upload a driver
first. For LPR, subnets, assignment filters, a relay device, or
macOS/Linux, use the full "Add printer" form instead -- Quick setup covers
only name, address, model, and target.

## [ THEMING ]
The header color and logo follow your tenant's Entra ID company branding
(Entra admin center > Company branding), refreshed once a day. If none is
set, or the app cannot reach Graph at that moment, it falls back to a
default color. This never blocks a page from loading. SharePoint's own
tenant theme is not read -- that uses a different authentication path, not
implemented here.

## [ RELAY -- WHEN THE SERVER CANNOT REACH THE PRINTER DIRECTLY ]
Set a printer's **"Relay SNMP/status checks through"** field to the exact
device name of a workstation running the Discovery agent on that network.
Use this when PrintDeploy runs somewhere that cannot route to a printer's
network directly -- most often because the server is off-site (for example,
in a cloud container) while the printer sits on a branch LAN.

The agent already polls outward over HTTPS, so nothing needs to be opened
inbound to it. It also runs a tight, roughly 1-minute poll for small relay
jobs (SNMP get/set, reachability) addressed to its own device name, runs
them locally, and posts the result back. This covers only SNMP status/config
and the **Query** button. The web-console proxy (**Open web page**) still
needs the server to reach the printer directly.

Deploy the agent broadly, to as many workstations as make sense, so a relay
candidate usually sits near any given printer. Which device to use for a
given printer is your call, based on what Discovery's own findings show can
reach it.

## [ SCAN MANAGER -- SCAN TO ONEDRIVE ]
**Off by default, and a materially bigger permission grant than the rest of
this app.** Every scan-capable MFP supports "scan to email" (SMTP) with no
vendor SDK, so that is what this uses. There is no safe way to hand-roll an
SMB server, and vendor scan apps (Ricoh, Xerox, HP's own embedded
platforms) need SDKs this project does not have. "Scan to SMB" and
vendor scan-app integration are not implemented, and are not on a near-term
roadmap, for that reason.

How it works: set `SCAN_ENABLED=true` and `SCAN_SMTP_PORT`, and run the
setup script with `-AllowScanManager`. This grants the app
**Files.ReadWrite.All**, an application permission with standing,
tenant-wide read/write access to *every* user's OneDrive. Review that grant
before turning this on. On each printer's own address book or scan button,
set the SMTP server to this container's address and port, and the
destination address to `<their-mailNickname>@anything` -- the part before
`@` must match the user's Entra `mailNickname`, usually the local part of
their email. A scan lands in that user's OneDrive, under `/Scans`.

- The SMTP receiver accepts unauthenticated connections from anything that
  can reach it. Bind `SCAN_SMTP_HOST` to an internal interface, or put your
  real mail relay in front and forward only from trusted sources to this
  port.
- Messages are capped at 30 MB. Only attachments with a filename are
  delivered, so a scan with no attachment (for example, an HTML-only
  notification) is a no-op.
- A recipient that does not match exactly one Entra user is dropped and
  logged, not retried.
- There is no confirmation sent back to the printer or the user, beyond the
  SMTP accept. Check the target OneDrive folder or the app's logs for
  delivery confirmation instead.

## [ AI ONBOARDING -- FOR PRINTERS WITH NO BUILT-IN CONFIG SUPPORT ]
Vendor web UIs for SNMP setup, scan-to-email relays, or alert destinations
differ too much to hand-write a plugin for every model. **AI onboarding**
reads a printer's own admin pages, and uses an LLM to work out which form
and fields reach a goal you describe in plain language -- for example, "set
the SNMP write community to X" or "point scan-to-email at
smtp.example.com". Off by default. Needs `ALLOW_AI_ONBOARDING=true`,
`AI_API_KEY` (an Anthropic API key), and a saved web login for that printer
(the same one the console proxy uses).

**The one rule this is built around: the AI only ever proposes a form
submission. It never submits one.** Review the exact URL, method, and
fields before anything is sent to the printer, on the printer's own edit
page under "AI onboarding." State the reason this matters: an LLM that
reads content it fetched itself, then acts on a physical device's admin
panel, is close to a textbook case for prompt injection -- a compromised or
spoofed printer page could contain text aimed at steering the model.
Keeping a human in the loop before any write is the actual defense here,
not an added nicety.

- It can browse to other pages on the *same* printer while looking for the
  right setting (`FETCH`). A fetch, or a proposed form action, pointing at
  any other host is refused and logged, never followed.
- Capped at 6 request/response steps per run, and 20,000 characters of page
  content per step. This bounds both cost and how much of a compromised
  page's content ever reaches the model.
- Every run's transcript -- pages fetched, the model's replies, what it
  proposed -- and every applied change go to the audit log.
- This is new this session and has not run against a real printer or a real
  Anthropic API call. The crawl/parse/apply mechanics are tested against a
  real local HTTP server over real sockets. The "which button to click"
  reasoning step is exercised with a scripted stand-in for the LLM in the
  test suite, not a live call.

## [ STATUS, USAGE, AND macOS/LINUX ]
- **Status:** set `MONITOR_MINUTES`. Alerts fire once when a printer goes
  offline, recovers, or drops to `SUPPLY_ALERT_PERCENT`. Supply and page
  values depend on what each printer reports over SNMP. A Teams workflow
  webhook may need the `text` field mapped into a card.
- **Usage:** turn this on in Discovery, and include every printing PC in
  the device groups. Page counts come from the Windows print log; copies
  and duplex are only as accurate as the driver reports them. This records
  who printed, so get privacy or works-council approval where required.
  Windows only.
- **macOS and Linux:** each printer has a downloadable CUPS script. On
  macOS, add it in Intune under Devices > macOS > Scripts, and run it as
  root. On Linux, run it with `sudo`. These scripts are not uploaded or
  targeted automatically, and vendor PPDs are not supported yet.
- **Self-service:** choose **Offer in Company Portal** on a printer
  (Windows only).

## [ DIAGNOSTICS ]
The **Diagnostics** page (in the nav bar once signed in) is the app's own
self-check. It reports whether packaging, Graph, the credential vault,
Discovery, the on-site relay, the scan manager, and AI onboarding each look
correctly configured, with a short reason for anything off or missing. This
is config/wiring sanity, not a guarantee: "OK" means nothing obviously
wrong was found, not that every permission or credential has been fully
exercised against a real tenant. Check this page first if a feature seems
to be silently doing nothing.

## [ SECURITY -- DEFAULT CREDENTIALS, SAVED LOGINS, AND BULK CONFIG ]
**Only against printers already in this tool's inventory, and only on
networks you are authorized to test.** Trying passwords against devices
without authorization is unlawful in most places, even on your own
employer's network, if your role does not cover it.

- **Default-credential check** (`ALLOW_CRED_CHECK=true`): tries about eight
  widely published default logins, one attempt each with a pause between
  them, at most once a day per printer. It reports whether one worked,
  never which one. Treat a hit as a finding to fix on the device, not as an
  invitation.
- **Saved credentials** (`VAULT_KEY`): an admin enters a printer's real
  login once; it is encrypted at rest. **Open web page** then proxies that
  printer's own web UI through this app, signed in automatically. This is a
  plain proxy with no link rewriting, so a page using absolute URLs or
  heavy JavaScript may not fully work.
- **Bulk config** sets the standard SNMP `contact` or `location` field on
  several printers at once, from the printer list. Supply the write
  community in the form, or leave it blank to use each printer's own saved
  SNMP community (set per printer, next to its saved web login) -- often
  `private`, if not disabled. Vendor web settings beyond this (IP, SNMP,
  alert emails, admin password) differ too much to generalize. Name a
  vendor and this can be added as a plugin.
- The API/MCP check-default-creds tool returns `true` or `false` only,
  never a password.

## [ FIRST TEST ]
Publish one printer to a group holding one test device. Check that the
app's content upload succeeds in Intune, that the printer appears, that a
test page prints, and that **Remove from devices** takes it away cleanly.

## [ SECURITY ]
- This tool can publish code that runs as SYSTEM on managed devices. Keep
  it on an internal network, behind HTTPS, and give the Printer admin role
  to few people. Consider Conditional Access on top of that.
- Only upload drivers from the vendor. Device scripts are fixed; admins
  supply data only, never code.
- `/data` holds drivers, printer definitions, and `audit.log`. Back it up.
  The client secret in `.env` expires after 6 months.

## [ LIMITS OF THIS VERSION ]
- Network printers over raw TCP or LPR, on x64 Windows only. No shared
  (`\\server\printer`) queues, and no ARM64 support.
- A subnet-targeted printer is removed within about 15 minutes of leaving
  every listed subnet (see "Roaming and policy overrides"), not switched
  to whichever other printer is nearest. Each printer is still one app for
  one address; there is no single app that follows a device between sites.
- No install-status page (use the app's own page in Intune instead), no
  driver deletion, and no approval step.
- A very large driver on a slow link may outlast the storage upload link.
  Publish again if that happens.
- One container instance only.

```
┌────────────────────────────────────────────────────────────────────────┐
│  This is not decided yet: Marketplace listing, VPN/VNet bridge,        │
│  companion app installs. See STATUS.md for the full build plan.       │
└────────────────────────────────────────────────────────────────────────┘
```
