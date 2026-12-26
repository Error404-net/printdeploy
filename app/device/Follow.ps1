# Scheduled task body, registered only for a printer that has subnets set. Removes the printer
# promptly when this device leaves every one of them, instead of waiting for Intune's own
# detection/requirement re-evaluation (which can take up to about a day). Reuses the exact same
# subnet-matching logic as Requirement.ps1.
$c = Get-Content "$PSScriptRoot\printer.json" -Raw -Encoding UTF8 | ConvertFrom-Json
function ConvertTo-IPNumber([string]$a) {
    $b = [System.Net.IPAddress]::Parse($a).GetAddressBytes()
    [uint64]$b[0] * 16777216 + [uint64]$b[1] * 65536 + [uint64]$b[2] * 256 + [uint64]$b[3]
}
$local = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } |
    ForEach-Object { $_.IPv4Address.IPAddress }
$onSite = $false
foreach ($ip in $local) {
    foreach ($cidr in $c.subnets) {
        $net, $bits = $cidr.Split('/')
        $size = [math]::Pow(2, 32 - [int]$bits)
        if ([math]::Floor((ConvertTo-IPNumber $ip) / $size) -eq [math]::Floor((ConvertTo-IPNumber $net) / $size)) { $onSite = $true }
    }
}
if (-not $onSite) {
    $key = "HKLM:\SOFTWARE\PrintDeploy\$($c.id)"
    $mark = Get-ItemProperty $key -ErrorAction SilentlyContinue
    $name = $mark.Name
    if ($name) {
        $printer = Get-Printer -Name $name -ErrorAction SilentlyContinue
        if ($printer) {
            Remove-Printer -Name $name
            Remove-PrinterPort -Name $printer.PortName -ErrorAction SilentlyContinue  # fails harmlessly if shared
        }
        foreach ($preset in @($mark.Presets -split ',' | Where-Object { $_ })) {
            Remove-Printer -Name $preset -ErrorAction SilentlyContinue
        }
        Remove-Item $key -Recurse -Force -ErrorAction SilentlyContinue
    }
    Unregister-ScheduledTask -TaskName "PrintDeploy-Follow-$($c.id)" -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item (Join-Path $env:ProgramData "PrintDeploy\Follow\$($c.id)") -Recurse -Force -ErrorAction SilentlyContinue
}
