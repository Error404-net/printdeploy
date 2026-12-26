$c = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__CONFIG__')) | ConvertFrom-Json
$mark = Get-ItemProperty "HKLM:\SOFTWARE\PrintDeploy\$($c.id)" -ErrorAction SilentlyContinue
if ($mark.Revision -ne $c.revision) { exit 1 }
$printer = Get-Printer -Name $c.name -ErrorAction SilentlyContinue
if (-not $printer) { exit 1 }

# A policy override (see Install-Printer.ps1) can change after install with no new revision, so
# check the printer's actual port against what's configured right now, not just at install time.
$addr, $port, $queue = $c.address, $c.port, $c.queue
$override = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\PrintDeploy\Overrides' -ErrorAction SilentlyContinue).($c.id)
if ($override) {
    $parts = $override -split ',', 2
    $addr = $parts[0].Trim()
    if ($parts.Count -gt 1 -and $parts[1].Trim()) {
        if ($c.protocol -eq 'lpr') { $queue = $parts[1].Trim() } else { $port = $parts[1].Trim() }
    }
}
$expected = if ($c.protocol -eq 'lpr') { "PD_LPR_${addr}_${queue}" } else { "PD_${addr}_${port}" }
if ($printer.PortName -ne $expected) { exit 1 }

# Each output profile is its own queue -- checked for existence only, not its full print-ticket
# (duplex/color/collate), which Set-PrintConfiguration does not expose a cheap way to read back.
foreach ($preset in $c.presets) {
    if (-not (Get-Printer -Name "$($c.name) ($($preset.name))" -ErrorAction SilentlyContinue)) { exit 1 }
}
Write-Output 'Detected'
exit 0
