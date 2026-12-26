# Outputs OnSite when the device has an address in one of the printer's subnets.
$c = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__CONFIG__')) | ConvertFrom-Json
function ConvertTo-IPNumber([string]$a) {
    $b = [System.Net.IPAddress]::Parse($a).GetAddressBytes()
    [uint64]$b[0] * 16777216 + [uint64]$b[1] * 65536 + [uint64]$b[2] * 256 + [uint64]$b[3]
}
$local = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } |
    ForEach-Object { $_.IPv4Address.IPAddress }
foreach ($ip in $local) {
    foreach ($cidr in $c.subnets) {
        $net, $bits = $cidr.Split('/')
        $size = [math]::Pow(2, 32 - [int]$bits)
        if ([math]::Floor((ConvertTo-IPNumber $ip) / $size) -eq [math]::Floor((ConvertTo-IPNumber $net) / $size)) {
            Write-Output 'OnSite'; exit 0
        }
    }
}
Write-Output 'OffSite'
exit 0
