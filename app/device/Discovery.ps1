# PrintDeploy discovery agent: reports installed printers and printers found on the local network.
# Read-only towards printers. The server can switch features on and off; it cannot send code.
$ErrorActionPreference = 'Stop'

function New-Tlv([byte]$Tag, [byte[]]$Body) { , [byte[]](@($Tag, $Body.Length) + $Body) }   # short form is enough for requests

function Read-Tlv([byte[]]$Data, [int]$At) {
    $tag = $Data[$At]; $n = [int]$Data[$At + 1]; $At += 2
    if ($n -band 0x80) {
        $size = $n -band 0x7F; $n = 0
        for ($i = 0; $i -lt $size; $i++) { $n = $n * 256 + $Data[$At + $i] }
        $At += $size
    }
    if ($At + $n -gt $Data.Length) { throw 'truncated' }
    @{ Tag = $tag; Start = $At; Next = $At + $n }
}

# SNMP v1 GET. Returns a string, a number, or $null.
function Get-SnmpValue([string]$Address, [string]$Oid, [string]$Community = 'public', [int]$Port = 161) {
    $p = [int[]]$Oid.Split('.')
    $bytes = New-Object System.Collections.Generic.List[byte]
    $bytes.Add($p[0] * 40 + $p[1])
    foreach ($v in $p[2..($p.Length - 1)]) {
        $chunk = @($v -band 0x7F)
        while ($v = $v -shr 7) { $chunk = @(0x80 -bor ($v -band 0x7F)) + $chunk }
        $bytes.AddRange([byte[]]$chunk)
    }
    $zero = New-Tlv 2 @(0)
    $binding = New-Tlv 0x30 ([byte[]]((New-Tlv 6 $bytes.ToArray()) + (New-Tlv 5 @())))
    $pdu = New-Tlv 0xA0 ([byte[]]((New-Tlv 2 @(1)) + $zero + $zero + (New-Tlv 0x30 $binding)))
    $msg = New-Tlv 0x30 ([byte[]]($zero + (New-Tlv 4 ([Text.Encoding]::ASCII.GetBytes($Community))) + $pdu))
    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = 1500
        $udp.Connect($Address, $Port)
        [void]$udp.Send($msg, $msg.Length)
        $from = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $r = $udp.Receive([ref]$from)
        $m = Read-Tlv $r 0
        $ver = Read-Tlv $r $m.Start; $com = Read-Tlv $r $ver.Next; $res = Read-Tlv $r $com.Next
        $id = Read-Tlv $r $res.Start; $err = Read-Tlv $r $id.Next; $idx = Read-Tlv $r $err.Next
        if ($r[$err.Start] -ne 0) { return $null }
        $list = Read-Tlv $r $idx.Next; $one = Read-Tlv $r $list.Start
        $name = Read-Tlv $r $one.Start; $val = Read-Tlv $r $name.Next
        if ($val.Tag -eq 4) { return [Text.Encoding]::UTF8.GetString($r, $val.Start, $val.Next - $val.Start).Trim([char]0, ' ') }
        if ($val.Tag -in 0x02, 0x41, 0x42) {
            [long]$num = 0
            for ($i = $val.Start; $i -lt $val.Next; $i++) { $num = $num * 256 + $r[$i] }
            if ($val.Tag -eq 2 -and ($r[$val.Start] -band 0x80)) { $num -= [long][math]::Pow(256, $val.Next - $val.Start) }
            return $num
        }
    } catch { return $null } finally { $udp.Close() }
}

# Which of the printer ports answer, tried for all hosts in parallel batches.
function Find-OpenPorts([string[]]$Addresses, [int[]]$Ports = @(9100, 515, 631), [int]$TimeoutMs = 700) {
    $open = @{}
    $todo = @(foreach ($a in $Addresses) { foreach ($port in $Ports) { , @($a, $port) } })
    for ($i = 0; $i -lt $todo.Count; $i += 64) {
        $batch = foreach ($t in $todo[$i..([math]::Min($i + 63, $todo.Count - 1))]) {
            $c = New-Object System.Net.Sockets.TcpClient
            @{ Client = $c; Address = $t[0]; Port = $t[1]; Task = $c.ConnectAsync([string]$t[0], [int]$t[1]) }
        }
        Start-Sleep -Milliseconds $TimeoutMs
        foreach ($b in $batch) {
            if ($b.Task.Status -eq 'RanToCompletion') { $open[$b.Address] = @($open[$b.Address]) + $b.Port | Where-Object { $_ } }
            $b.Client.Close()
        }
    }
    $open
}

function ConvertTo-IPNumber([string]$a) {
    $b = [System.Net.IPAddress]::Parse($a).GetAddressBytes()
    [uint64]$b[0] * 16777216 + [uint64]$b[1] * 65536 + [uint64]$b[2] * 256 + [uint64]$b[3]
}

function Test-InSubnet([string]$Ip, [string]$Cidr) {
    $net, $bits = $Cidr.Split('/'); $size = [math]::Pow(2, 32 - [int]$bits)
    [math]::Floor((ConvertTo-IPNumber $Ip) / $size) -eq [math]::Floor((ConvertTo-IPNumber $net) / $size)
}

# Only the /24 (or smaller) around the device's own private address, and only if allowed.
function Get-ScanTargets([string]$Ip, [int]$Prefix, [string[]]$Allowed) {
    if (-not ((Test-InSubnet $Ip '10.0.0.0/8') -or (Test-InSubnet $Ip '172.16.0.0/12') -or (Test-InSubnet $Ip '192.168.0.0/16'))) { return }
    if ($Allowed -and -not ($Allowed | Where-Object { Test-InSubnet $Ip $_ })) { return }
    $size = [int][math]::Pow(2, 32 - [math]::Min([math]::Max($Prefix, 24), 30))
    $me = ConvertTo-IPNumber $Ip
    $first = $me - ($me % $size)
    for ($n = $first + 1; $n -lt $first + $size - 1; $n++) {
        if ($n -ne $me) { '{0}.{1}.{2}.{3}' -f (($n -shr 24) -band 255), (($n -shr 16) -band 255), (($n -shr 8) -band 255), ($n -band 255) }
    }
}

function Get-WebTitle([string]$Address) {
    try {
        $html = (Invoke-WebRequest "http://$Address/" -UseBasicParsing -TimeoutSec 3).Content
        if ($html -match '(?is)<title[^>]*>(.*?)</title>') { return $Matches[1].Trim() }
    } catch {}
}

function Get-InstalledPrinters {
    $ports = @{}
    Get-PrinterPort | ForEach-Object { $ports[$_.Name] = $_.PrinterHostAddress }
    Get-Printer | Where-Object { $_.Name -notmatch 'Microsoft|OneNote|Fax|PDF' } | ForEach-Object {
        @{ name = $_.Name; driver = $_.DriverName; port = $_.PortName; address = $ports[$_.PortName] }
    }
    # Shared-queue connections belong to users; SYSTEM only sees them in the loaded user hives.
    Get-ChildItem 'Registry::HKEY_USERS\*\Printers\Connections\*' -ErrorAction SilentlyContinue |
        ForEach-Object { @{ name = $_.PSChildName.Replace(',', '\'); driver = ''; port = 'shared'; address = $null } }
}

# Completed jobs from the Windows print log. Document names are deliberately not read.
function ConvertFrom-PrintEvent($Event) {
    $d = ([xml]$Event.ToXml()).Event.UserData.DocumentPrinted
    @{ id = $Event.RecordId; time = $Event.TimeCreated.ToUniversalTime().ToString('o')
       user = [string]$d.Param3; printer = [string]$d.Param5; pages = [int]$d.Param8 }
}

function Get-PrintJobs([long]$After) {
    & "$env:windir\System32\wevtutil.exe" sl Microsoft-Windows-PrintService/Operational /e:true | Out-Null
    $query = "*[System[(EventID=307) and (EventRecordID>$After)]]"
    Get-WinEvent -LogName Microsoft-Windows-PrintService/Operational -FilterXPath $query -Oldest -MaxEvents 500 -ErrorAction SilentlyContinue |
        ForEach-Object { ConvertFrom-PrintEvent $_ }
}

function Invoke-Discovery {
    $dir = $PSScriptRoot
    $c = Get-Content "$dir\config.json" -Raw | ConvertFrom-Json
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $headers = @{ Authorization = "Bearer $($c.token)" }
    $s = Invoke-RestMethod "$($c.url)/api/agent/config?device=$([uri]::EscapeDataString($env:COMPUTERNAME))" -Headers $headers -TimeoutSec 30
    if (-not $s.enabled) { return }
    $stamp = "$dir\last-run.txt"
    if ((Test-Path $stamp) -and ((Get-Date) - (Get-Item $stamp).LastWriteTime).TotalHours -lt $s.interval_hours) { return }

    $report = @{ device = $env:COMPUTERNAME; installed = @(); found = @() }
    if ($s.inventory) { $report.installed = @(Get-InstalledPrinters) }
    $mark = "$dir\usage-mark.txt"
    if ($s.usage) {
        $after = 0L
        if (Test-Path $mark) { $after = [long](Get-Content $mark -Raw) }
        $report.usage = @(Get-PrintJobs $after)
    }
    if ($s.scan) {
        $targets = @(Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } |
            ForEach-Object { $_.IPv4Address } | ForEach-Object { Get-ScanTargets $_.IPAddress $_.PrefixLength $s.subnets })
        if ($targets) {
            $open = Find-OpenPorts $targets
            $report.found = @(foreach ($a in $open.Keys) {
                $get = { param($oid) Get-SnmpValue $a $oid $s.community }
                @{ address = $a; ports = @($open[$a])
                   model = (& $get '1.3.6.1.2.1.25.3.2.1.3.1'); system = (& $get '1.3.6.1.2.1.1.1.0')
                   serial = (& $get '1.3.6.1.2.1.43.5.1.1.17.1'); pages = (& $get '1.3.6.1.2.1.43.10.2.1.4.1.1')
                   supply_max = (& $get '1.3.6.1.2.1.43.11.1.1.8.1.1'); supply_level = (& $get '1.3.6.1.2.1.43.11.1.1.9.1.1')
                   web = (Get-WebTitle $a) }
            })
        }
    }
    $body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $report -Depth 5))
    Invoke-RestMethod "$($c.url)/api/agent/report" -Method Post -Headers $headers -Body $body -ContentType 'application/json' -TimeoutSec 60 | Out-Null
    Set-Content $stamp (Get-Date -Format o)
    # Advance only after the server accepted the report.
    if ($s.usage -and $report.usage.Count) { Set-Content $mark $report.usage[-1].id }
}

if ($MyInvocation.InvocationName -ne '.') { Invoke-Discovery }
