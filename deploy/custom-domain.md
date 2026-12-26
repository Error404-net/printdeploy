# Custom domain

Assumes `azure.<your-domain>` is already a delegated Azure DNS zone. This doc
does not create that zone -- only you know which resource group and
subscription it lives in, and this environment has no Azure access to look
it up. If it is *not* set up yet, stop here and delegate it first (an NS
record change at wherever `<your-domain>`'s zone lives today, pointing
`azure.<your-domain>` at the new zone's four Azure name servers), then come
back.

Do this **before** running `New-AppRegistration.ps1`, so the Entra app is
registered against the final URL from the start and never needs
re-registering.

## [ 1. DEPLOY THE APP, GET ITS TWO DNS VALUES ]

Deploy `azuredeploy.json` as usual (see `deploy/README.md`), with
`appName` set to whatever you like -- its `*.azurewebsites.net` name does
not need to match the custom domain; the custom domain layers on top. Read
two new outputs from that deployment:

- `defaultHostName` -- the CNAME target, e.g. `printdeploy.azurewebsites.net`.
- `customDomainVerificationId` -- the TXT value Azure uses to confirm you
  own the app before it accepts the custom domain.

```
az deployment group show --resource-group <rg> --name <deployment-name> \
  --query "properties.outputs.{host:defaultHostName.value,verify:customDomainVerificationId.value}"
```

## [ 2. ADD TWO RECORDS IN THE EXISTING azure.<your-domain> ZONE ]

Replace `<dns-rg>` with the resource group that holds the
`azure.<your-domain>` zone -- not necessarily the same resource group as the
app.

```
az network dns record-set cname set-record \
  --zone-name azure.<your-domain> --resource-group <dns-rg> \
  --record-set-name print --cname <defaultHostName>

az network dns record-set txt add-record \
  --zone-name azure.<your-domain> --resource-group <dns-rg> \
  --record-set-name asuid.print --value <customDomainVerificationId>
```

This gives you `print.azure.<your-domain>` (CNAME) and
`asuid.print.azure.<your-domain>` (TXT), matching the pattern App Service
requires for domain verification.

## [ 3. WAIT FOR PROPAGATION, THEN CHECK ]

```
dig CNAME print.azure.<your-domain>
dig TXT asuid.print.azure.<your-domain>
```

Both must resolve, from outside Azure's own network, before step 4 will
succeed. This is usually fast for an Azure DNS zone, but is not
instantaneous -- a failed bind in step 4 most often means "not propagated
yet," not a real error. Retry after a few minutes.

## [ 4. BIND THE CUSTOM DOMAIN, ADD A FREE MANAGED CERTIFICATE ]

```
az webapp config hostname add --webapp-name <appName> \
  --resource-group <rg> --hostname print.azure.<your-domain>

az webapp config ssl create --hostname print.azure.<your-domain> \
  --resource-group <rg> --name <appName>
# Prints a certificate thumbprint. Use it in the next command.

az webapp config ssl bind --certificate-thumbprint <thumbprint> \
  --ssl-type SNI --resource-group <rg> --name <appName>
```

The managed certificate auto-renews. It only covers this one hostname.

## [ 5. POINT THE APP AT ITS REAL URL ]

If you registered the Entra app against `print.azure.<your-domain>` in step
1 already, skip this -- `BASE_URL` was already set correctly at deploy
time. Otherwise, update it now, and re-register the redirect URI to match:

```
az webapp config appsettings set --resource-group <rg> --name <appName> \
  --settings BASE_URL=https://print.azure.<your-domain>
```

Then re-run `setup/New-AppRegistration.ps1 -BaseUrl https://print.azure.<your-domain>`,
or add that exact redirect URI to the existing app registration by hand in
Entra, and consent again.

## [ HONESTY CHECK ]

This has not been run against a real Azure DNS zone or a real App Service
custom domain -- this environment has no `az` CLI and no Azure subscription.
The commands above are Azure's own standard, documented pattern for a
custom domain plus a free managed certificate on App Service for
Containers, not something invented for this project. The one thing worth
double-checking yourself: step 4 genuinely fails if step 3's records have
not propagated yet, and that failure looks like an error, not a "try again
later" message -- if it happens, wait and retry rather than assume
something is broken.
