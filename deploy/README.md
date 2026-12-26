```
┌──────────────────────────────────────────────────────────────────────────┐
│  D E P L O Y   T O   A Z U R E                                          │
└──────────────────────────────────────────────────────────────────────────┘
```

A one-click path alongside the `docker compose` setup in the main README.
Fork this repo. Push to `main`. Click the button. No `az`/`bicep` CLI is
needed on your side.

**What this is not:** an Azure Marketplace *listing* (that needs your own
Partner Center account and certification), or a VPN/VNet bridge into a
printer subnet (the existing on-site relay agent already solves "reach
printers behind a firewall" without one -- see the main README). This is
infrastructure-as-code for the app itself, nothing more.

## [ ONE-TIME SETUP ]

1. **Fork this repo**, then push anything to `main` (or run the "Build and
   push container image" workflow by hand, from the Actions tab).
   `.github/workflows/build-and-push.yml` builds the Dockerfile and pushes
   it to `ghcr.io/<you>/<repo>:latest`, using the repo's own built-in
   `GITHUB_TOKEN`. No registry secret to create.
2. **Make the package public.** A GHCR package built this way defaults to
   private. On GitHub: your profile or org -> Packages -> the new package
   -> Package settings -> Change visibility -> Public. (Or skip this and
   add registry credentials to the template instead -- see "Private
   image" below.)
3. **Pick your app's name now.** It becomes
   `https://<name>.azurewebsites.net`, and you need that exact URL *before*
   deploying, to register it as the redirect URI:
   ```
   Install-Module Microsoft.Graph -Scope CurrentUser
   ./setup/New-AppRegistration.ps1 -BaseUrl https://<name>.azurewebsites.net
   ```
   This prints the tenant ID, client ID, and client secret the deploy
   button asks for next. It is also where the Graph permissions this app
   needs actually get consented to -- the ARM template only provisions
   compute and storage; it does not touch Entra.
4. **Click:**

   [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FOWNER%2FREPO%2Fmain%2Fdeploy%2Fazuredeploy.json)

   Replace `OWNER%2FREPO` in that link (or in the badge, once you copy it
   into your own fork's README) with your fork's own `owner/repo`. Fill in
   the same app name from step 3, your container image
   (`ghcr.io/<you>/<repo>:latest`), and the tenant ID, client ID, and
   client secret from step 3.
5. Once deployed, visit the URL. It redirects to **/install**, the same as
   running it anywhere else: the permission-consent screen, then sign-in,
   then Quick setup. `VAULT_KEY` and any optional feature flags
   (`ALLOW_AI_ONBOARDING`, `SCAN_ENABLED`, and so on) still go through that
   page, or your own app-setting edits afterward. This template only
   pre-seeds what the app cannot boot without -- `SECRET_KEY`, generated
   fresh per deployment -- plus the three Entra values.

## [ WHAT THE TEMPLATE PROVISIONS ]

- An App Service plan, plus a Linux Web App for Containers, running the
  image from step 1.
- A Storage Account with an Azure Files share, mounted at `/data` -- the
  same path `Store` already defaults to, so printer, driver, and vault
  state survives restarts and redeploys.
- `BASE_URL`, `WEBSITES_PORT=8080`, and the Entra values, as app settings.

## [ CUSTOM DOMAIN ]

Want this on your own domain instead of `*.azurewebsites.net`? See
`deploy/custom-domain.md` -- it assumes you already have an Azure DNS zone
for the subdomain you're binding, and walks through the two DNS records,
the hostname binding, and the free managed certificate.

## [ HARDENING PAST THE ONE-CLICK DEFAULT ]

- **Secrets as plain app settings.** `CLIENT_SECRET` and `SECRET_KEY` sit
  as ordinary App Service app settings: encrypted at rest, but visible to
  anyone with Reader access on the web app. For a production tenant, move
  them to Key Vault, and reference them with `@Microsoft.KeyVault(...)`
  app-setting syntax instead. This is not done here, to keep the one-click
  path to a single resource group, with no managed-identity or
  access-policy wiring to get wrong.
- **Private image.** If you would rather not make the GHCR package public,
  add `DOCKER_REGISTRY_SERVER_URL` (`https://ghcr.io`),
  `DOCKER_REGISTRY_SERVER_USERNAME`, and `DOCKER_REGISTRY_SERVER_PASSWORD`
  (a GitHub PAT with `read:packages`) as additional app settings in the
  template.

## [ HONESTY CHECK ]

State what was tested, then what was not. The template's JSON was
hand-validated: it parses cleanly, and `newGuid()` is only used where ARM
allows it, as a parameter default.

What has now been run for real, with no Azure subscription available: the
exact Docker image this template deploys was built from this repo's own
Dockerfile, and run with the same inputs App Service gives it --
`BASE_URL`/`TENANT_ID`/`CLIENT_ID`/`CLIENT_SECRET`/`SECRET_KEY` as app
settings, and a volume mounted at `/data` standing in for the Azure Files
share. That run caught a real bug: the image dropped to a non-root `app`
user, but a freshly mounted volume keeps its own (root) ownership, so the
app could not write to `/data`, and crashed on boot. Fixed with
`entrypoint.sh`: it starts as root, `chown`s `DATA_DIR` to `app`, then
drops privilege, falling back to running as root (not crash-looping) if
the mount refuses `chown` outright. After the fix: the container boots,
redirects to `/install`, and a real POST through `/install` wrote
`install_state.json` into the mounted volume correctly.

**What is still only paper-tested:** the ARM template's resources
themselves -- App Service plan, storage account, file share, the
`azureStorageAccounts` mount config -- have never been through a real
`az deployment group create`. This environment has no `az` CLI and no
Azure subscription. The local test above proves the *container* is correct
under the storage-mount pattern the template uses. It does not prove the
template's Azure resource definitions are free of typos or API-version
issues. Before trusting this with a real tenant, run
`az deployment group validate --resource-group <rg> --template-file deploy/azuredeploy.json`
yourself, and do a first deploy into a throwaway resource group. If Azure
Files' real CIFS mount behaves differently from a local bind mount (some
network filesystems refuse `chown` even to root), the entrypoint's
fallback should still keep the app running as root, rather than crashing
-- but that exact path has not been exercised against a real Azure Files
share either.
