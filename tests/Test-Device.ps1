# Runs the install, detect and uninstall scripts against fake printing cmdlets and a fake registry.
$root = Split-Path $PSScriptRoot
$tmp = Join-Path ([IO.Path]::GetTempPath()) "pdtest$PID"
New-Item $tmp -ItemType Directory -Force | Out-Null
Copy-Item "$root/app/device/*.ps1" $tmp
$global:reg = @{}; $global:printers = @{}; $global:ports = @{}; $global:tasks = @{}; $global:tickets = @{}; $global:fail = 0
$env:ProgramData = $tmp
function Check($label, $ok) { if ($ok) { "PASS  $label" } else { "FAIL  $label"; $global:fail++ } }
function Set-Service {} ; function Start-Service {}
function Test-Path { param($Path) $global:reg.ContainsKey($Path) }
function New-Item { param($Path, [switch]$Force, $ItemType) $global:reg[$Path] = @{} }
function Get-ItemProperty { param($Path, $ErrorAction) if ($global:reg.ContainsKey($Path)) { [pscustomobject]$global:reg[$Path] } }
function Set-ItemProperty { param($Path, $Name, $Value) $global:reg[$Path][$Name] = $Value }
function Remove-Item { param($Path, [switch]$Recurse, [switch]$Force) $global:reg.Remove($Path) }
function Get-PrinterDriver { param($Name, $ErrorAction) $true }
function Get-PrinterPort { param($Name, $ErrorAction) $global:ports[$Name] }
function Add-PrinterPort { param($Name, $PrinterHostAddress, $PortNumber, $LprHostAddress, $LprQueueName) $global:ports[$Name] = $true }
function Remove-PrinterPort { param($Name, $ErrorAction) $global:ports.Remove($Name) }
function Get-Printer { param($Name, $ErrorAction) $global:printers[$Name] }
function Add-Printer { param($Name, $PortName, $DriverName) $global:printers[$Name] = [pscustomobject]@{ Name = $Name; PortName = $PortName } }
function Set-Printer { param($Name, $PortName, $DriverName) Add-Printer $Name $PortName }
function Remove-Printer { param($Name, $ErrorAction) $global:printers.Remove($Name) }
function Set-PrintConfiguration { param($PrinterName, $DuplexingMode, $Color, $Collate) $global:tickets[$PrinterName] = @{ Duplex = $DuplexingMode; Color = $Color; Collate = $Collate } }
function Copy-Item { param($Path, $Destination, [switch]$Force) }
function Get-ScheduledTask { param($TaskName, $ErrorAction) if ($global:tasks.ContainsKey($TaskName)) { $true } }
function Register-ScheduledTask { param($TaskName, $Action, $Trigger, $Settings, $User, [switch]$Force) $global:tasks[$TaskName] = $true }
function Unregister-ScheduledTask { param($TaskName, [switch]$Confirm, $ErrorAction) $global:tasks.Remove($TaskName) }
function New-ScheduledTaskAction { param($Execute, $Argument) }
function New-ScheduledTaskTrigger { param([switch]$Once, $At, $RepetitionInterval, $RepetitionDuration, $RandomDelay) }
function New-ScheduledTaskSettingsSet { param([switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries, [switch]$StartWhenAvailable) }
function Get-NetIPConfiguration { $global:netconfig }

function Use-Config($c) {
    $c | ConvertTo-Json | Set-Content "$tmp/printer.json"
    $b = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($c | ConvertTo-Json)))
    (Get-Content "$root/app/device/Detect.ps1" -Raw).Replace('__CONFIG__', $b) | Set-Content "$tmp/detect.ps1"
}
function Run($script) { & "$tmp/$script" | Out-Null; $LASTEXITCODE }
function Set-LocalIP($ip) {
    $global:netconfig = @([pscustomobject]@{
        IPv4DefaultGateway = [pscustomobject]@{ NextHop = '0.0.0.0' }
        NetAdapter = [pscustomobject]@{ Status = 'Up' }
        IPv4Address = [pscustomobject]@{ IPAddress = $ip }
    })
}
$c = @{ id = 'p1'; name = "O'Brien's $(1) printer"; address = '10.1.2.3'; protocol = 'raw'; port = 9100; queue = ''; model = 'M'; revision = 'r1'; subnets = @() }
Use-Config $c
Check 'not detected before install' ((Run detect.ps1) -eq 1)
Check 'install' ((Run Install-Printer.ps1) -eq 0 -and $global:printers[$c.name].PortName -eq 'PD_10.1.2.3_9100')
Check 'detected' ((Run detect.ps1) -eq 0)
$old = $c.name; $c.name = 'Renamed'; $c.protocol = 'lpr'; $c.queue = 'q'; $c.revision = 'r2'; Use-Config $c
Check 'new revision not detected' ((Run detect.ps1) -eq 1)
Check 'update renames and re-ports' ((Run Install-Printer.ps1) -eq 0 -and -not $global:printers[$old] -and $global:printers['Renamed'].PortName -eq 'PD_LPR_10.1.2.3_q')
Check 'uninstall' ((Run Uninstall-Printer.ps1) -eq 0 -and $global:printers.Count -eq 0 -and $global:reg.Count -eq 0)

# Subnet-targeted printer: a Follow task is registered, and leaving every listed subnet
# removes the printer promptly instead of waiting on Intune's own re-evaluation.
$global:reg = @{}; $global:printers = @{}; $global:ports = @{}; $global:tasks = @{}
$f = @{ id = 'p2'; name = 'Lobby'; address = '10.5.0.9'; protocol = 'raw'; port = 9100; queue = ''
        model = 'M'; revision = 'r1'; subnets = @('10.5.0.0/24') }
Use-Config $f
Set-LocalIP '10.5.0.50'
Check 'install registers a Follow task' ((Run Install-Printer.ps1) -eq 0 -and $global:tasks.ContainsKey('PrintDeploy-Follow-p2'))
(Get-Content "$root/app/device/Follow.ps1" -Raw) | Set-Content "$tmp/Follow.ps1"
Check 'follow keeps the printer while on-site' ((Run Follow.ps1) -eq 0 -and $global:printers['Lobby'])
Set-LocalIP '10.9.9.9'
Check 'follow removes the printer once off-site' ((Run Follow.ps1) -eq 0 -and -not $global:printers['Lobby'] -and -not $global:tasks.ContainsKey('PrintDeploy-Follow-p2'))

# Policy override: an admin can redirect the printer's port without a new package revision,
# and Detect.ps1 reflects the override (or its absence) rather than only the baked config.
$global:reg = @{}; $global:printers = @{}; $global:ports = @{}; $global:tasks = @{}
$o = @{ id = 'p3'; name = 'Dock'; address = '10.1.1.1'; protocol = 'raw'; port = 9100; queue = ''
        model = 'M'; revision = 'r1'; subnets = @() }
Use-Config $o
Run Install-Printer.ps1 | Out-Null
Check 'baked address before any override' ($global:printers['Dock'].PortName -eq 'PD_10.1.1.1_9100')
$global:reg['HKLM:\SOFTWARE\Policies\PrintDeploy\Overrides'] = @{ p3 = '10.2.2.2,9200' }
Check 'override not yet applied is detected as drift' ((Run detect.ps1) -eq 1)
Check 'reinstall applies the override' ((Run Install-Printer.ps1) -eq 0 -and $global:printers['Dock'].PortName -eq 'PD_10.2.2.2_9200')
Check 'detect reflects the active override' ((Run detect.ps1) -eq 0)
$global:reg.Remove('HKLM:\SOFTWARE\Policies\PrintDeploy\Overrides')
Check 'removing the override is detected as drift too' ((Run detect.ps1) -eq 1)
Check 'reinstall falls back to the baked address' ((Run Install-Printer.ps1) -eq 0 -and $global:printers['Dock'].PortName -eq 'PD_10.1.1.1_9100')

# Output profiles: extra queues sharing the base printer's port/driver, with their own
# print-ticket defaults, added/renamed/removed as the preset list changes across revisions.
$global:reg = @{}; $global:printers = @{}; $global:ports = @{}; $global:tasks = @{}; $global:tickets = @{}
$pr = @{ id = 'p4'; name = 'Fiery'; address = '10.3.3.3'; protocol = 'raw'; port = 9100; queue = ''
         model = 'M'; revision = 'r1'; subnets = @()
         presets = @(@{ name = 'Draft'; duplex = $null; color = $false; collate = $null },
                    @{ name = 'Letterhead'; duplex = 'TwoSidedLongEdge'; color = $null; collate = $true }) }
Use-Config $pr
Check 'install creates preset queues' ((Run Install-Printer.ps1) -eq 0 -and
    $global:printers["Fiery (Draft)"].PortName -eq 'PD_10.3.3.3_9100' -and $global:printers['Fiery (Letterhead)'])
Check 'preset tickets applied' ($global:tickets['Fiery (Draft)'].Color -eq $false -and
    $global:tickets['Fiery (Letterhead)'].Duplex -eq 'TwoSidedLongEdge' -and $global:tickets['Fiery (Letterhead)'].Collate -eq $true)
Check 'detected with presets present' ((Run detect.ps1) -eq 0)
$global:printers.Remove('Fiery (Letterhead)')
Check 'missing preset queue is drift' ((Run detect.ps1) -eq 1)
$pr.presets = @(@{ name = 'Draft'; duplex = $null; color = $false; collate = $null }); $pr.revision = 'r2'; Use-Config $pr
Check 'dropping a preset removes its queue' ((Run Install-Printer.ps1) -eq 0 -and
    $global:printers['Fiery (Draft)'] -and -not $global:printers['Fiery (Letterhead)'])
Check 'uninstall removes remaining preset queues too' ((Run Uninstall-Printer.ps1) -eq 0 -and
    -not $global:printers['Fiery'] -and -not $global:printers['Fiery (Draft)'])

Microsoft.PowerShell.Management\Remove-Item $tmp -Recurse -Force
$err = $null
[System.Management.Automation.Language.Parser]::ParseFile("$root/setup/New-AppRegistration.ps1", [ref]$null, [ref]$err) | Out-Null
Check 'setup script parses' (-not $err)
"$global:fail failure(s)"; exit $global:fail
