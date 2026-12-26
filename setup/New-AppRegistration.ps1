<#
.SYNOPSIS  Creates the app registration in your tenant and prints the .env values.
           Needs the Microsoft.Graph module and a Global Administrator (for admin consent).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$BaseUrl = 'http://localhost:8080',
    [switch]$AllowApiPublish,  # gives the app standing permission to publish with no user signed in
    [switch]$AllowScanManager  # gives the app standing, tenant-wide read/write access to every user's OneDrive
)
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.Graph.Applications, Microsoft.Graph.Identity.SignIns
Connect-MgGraph -Scopes 'Application.ReadWrite.All', 'DelegatedPermissionGrant.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All' -NoWelcome

$graph = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"
$scopes = 'DeviceManagementApps.ReadWrite.All', 'DeviceManagementConfiguration.ReadWrite.All', 'Group.ReadWrite.All', 'User.ReadBasic.All', 'Device.Read.All'
$access = @($scopes | ForEach-Object { $s = $_; @{ Id = ($graph.Oauth2PermissionScopes | Where-Object Value -eq $s).Id; Type = 'Scope' } })
$role = @{ Id = [guid]::NewGuid().Guid; Value = 'PrinterAdmin'; DisplayName = 'Printer admin'
           Description = 'Can publish printers'; AllowedMemberTypes = @('User'); IsEnabled = $true }

# One ShouldProcess guard around the whole sequence, not one per call: each step below depends
# on IDs returned by the one before it, so there is nothing real to do partway through in
# -WhatIf mode. -WhatIf prints what would be created and connects to Graph read-only, but
# creates nothing.
$extras = @()
if ($AllowApiPublish) { $extras += 'standing app-only Intune publish rights (ALLOW_API_PUBLISH)' }
if ($AllowScanManager) { $extras += "tenant-wide OneDrive read/write via Files.ReadWrite.All (SCAN_ENABLED)" }
$what = "app registration 'PrintDeploy', redirect URI $BaseUrl/auth/callback, a client secret" +
    $(if ($extras) { ", and $($extras -join ' and ')" } else { '' })
if ($PSCmdlet.ShouldProcess('Entra tenant', "Create $what")) {
    $app = New-MgApplication -DisplayName 'PrintDeploy' -SignInAudience 'AzureADMyOrg' `
        -Web @{ RedirectUris = @("$($BaseUrl.TrimEnd('/'))/auth/callback") } -AppRoles @($role) `
        -RequiredResourceAccess @(@{ ResourceAppId = $graph.AppId; ResourceAccess = $access })
    $sp = New-MgServicePrincipal -AppId $app.AppId -AppRoleAssignmentRequired
    New-MgOauth2PermissionGrant -ClientId $sp.Id -ConsentType AllPrincipals -ResourceId $graph.Id -Scope ($scopes -join ' ') | Out-Null
    if ($AllowApiPublish) {
        # Unattended publishing only reads groups; group changes always need a signed-in admin.
        foreach ($s in 'DeviceManagementApps.ReadWrite.All', 'Group.Read.All') {
            $appRole = $graph.AppRoles | Where-Object Value -eq $s
            New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -PrincipalId $sp.Id -ResourceId $graph.Id -AppRoleId $appRole.Id | Out-Null
        }
        'ALLOW_API_PUBLISH=true'
    }
    if ($AllowScanManager) {
        # Tenant-wide, standing OneDrive write access -- only for the scan-to-OneDrive feature.
        # Read the "Scan manager" section of the README before turning this on.
        $appRole = $graph.AppRoles | Where-Object Value -eq 'Files.ReadWrite.All'
        New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -PrincipalId $sp.Id -ResourceId $graph.Id -AppRoleId $appRole.Id | Out-Null
        'SCAN_ENABLED=true'
    }
    $secret = Add-MgApplicationPassword -ApplicationId $app.Id -PasswordCredential @{ DisplayName = 'container'; EndDateTime = (Get-Date).AddMonths(6) }

    "TENANT_ID=$((Get-MgContext).TenantId)"
    "CLIENT_ID=$($app.AppId)"
    "CLIENT_SECRET=$($secret.SecretText)"
    "BASE_URL=$BaseUrl"
    "SECRET_KEY=$([guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N'))"
    Write-Warning "Now assign admins: Entra > Enterprise applications > PrintDeploy > Users and groups > role 'Printer admin'."
}
