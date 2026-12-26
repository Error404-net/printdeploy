# Runs the install, detect and uninstall scripts against fake printing cmdlets and a fake registry.
$root = Split-Path $PSScriptRoot
$tmp = Join-Path ([IO.Path]::GetTempPath()) "pdtest$PID"
New-Item $tmp -ItemType Directory -Force | Out-Null
Copy-Item "$root/app/device/*.ps1" $tmp
$global:reg = @{}; $global:printers = @{}; $global:ports = @{}; $global:fail = 0
function Check($label, $ok) { if ($ok) { "PASS  $label" } else { "FAIL  $label"; $global:fail++ } }
function Set-Service {} ; function Start-Service {}
function Test-Path { param($Path) $global:reg.ContainsKey($Path) }
function New-Item { param($Path, [switch]$Force) $global:reg[$Path] = @{} }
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

function Use-Config($c) {
    $c | ConvertTo-Json | Set-Content "$tmp/printer.json"
    $b = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($c | ConvertTo-Json)))
    (Get-Content "$root/app/device/Detect.ps1" -Raw).Replace('__CONFIG__', $b) | Set-Content "$tmp/detect.ps1"
}
function Run($script) { & "$tmp/$script" | Out-Null; $LASTEXITCODE }
$c = @{ id = 'p1'; name = "O'Brien's $(1) printer"; address = '10.1.2.3'; protocol = 'raw'; port = 9100; queue = ''; model = 'M'; revision = 'r1'; subnets = @() }
Use-Config $c
Check 'not detected before install' ((Run detect.ps1) -eq 1)
Check 'install' ((Run Install-Printer.ps1) -eq 0 -and $global:printers[$c.name].PortName -eq 'PD_10.1.2.3_9100')
Check 'detected' ((Run detect.ps1) -eq 0)
$old = $c.name; $c.name = 'Renamed'; $c.protocol = 'lpr'; $c.queue = 'q'; $c.revision = 'r2'; Use-Config $c
Check 'new revision not detected' ((Run detect.ps1) -eq 1)
Check 'update renames and re-ports' ((Run Install-Printer.ps1) -eq 0 -and -not $global:printers[$old] -and $global:printers['Renamed'].PortName -eq 'PD_LPR_10.1.2.3_q')
Check 'uninstall' ((Run Uninstall-Printer.ps1) -eq 0 -and $global:printers.Count -eq 0 -and $global:reg.Count -eq 0)
Microsoft.PowerShell.Management\Remove-Item $tmp -Recurse -Force
$err = $null
[System.Management.Automation.Language.Parser]::ParseFile("$root/setup/New-AppRegistration.ps1", [ref]$null, [ref]$err) | Out-Null
Check 'setup script parses' (-not $err)
"$global:fail failure(s)"; exit $global:fail
