# PrintDeploy relay: lets this on-site machine run SNMP/reachability checks for printers the
# server cannot route to directly (e.g. the server runs off-site). Pure pull: this machine polls
# out over HTTPS every minute for a short window and claims jobs addressed to its own device name,
# so no inbound firewall hole or special network setup is needed on this workstation.
# Deployed with the Discovery agent; same opt-in config, no extra install.
$ErrorActionPreference = 'Stop'

function New-Tlv([byte]$Tag, [byte[]]$Body) { , [byte[]](@($Tag, $Body.Length) + $Body) }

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

function ConvertTo-OidBytes([string]$Oid) {
    $p = [int[]]$Oid.Split('.')
    $bytes = New-Object System.Collections.Generic.List[byte]
    $bytes.Add($p[0] * 40 + $p[1])
    foreach ($v in $p[2..($p.Length - 1)]) {
        $chunk = @($v -band 0x7F)
        while ($v = $v -shr 7) { $chunk = @(0x80 -bor ($v -band 0x7F)) + $chunk }
        $bytes.AddRange([byte[]]$chunk)
    }
    $bytes.ToArray()
}

function Get-SnmpValue([string]$Address, [string]$Oid, [string]$Community = 'public', [int]$Port = 161) {
    $zero = New-Tlv 2 @(0)
    $binding = New-Tlv 0x30 ([byte[]]((New-Tlv 6 (ConvertTo-OidBytes $Oid)) + (New-Tlv 5 @())))
    $pdu = New-Tlv 0xA0 ([byte[]]((New-Tlv 2 @(1)) + $zero + $zero + (New-Tlv 0x30 $binding)))
    $msg = New-Tlv 0x30 ([byte[]]($zero + (New-Tlv 4 ([Text.Encoding]::ASCII.GetBytes($Community))) + $pdu))
    Send-SnmpMessage $Address $Port $msg
}

# SNMP v1 SET of an OctetString value (contact/location are strings, not integers).
function Set-SnmpString([string]$Address, [string]$Oid, [string]$Value, [string]$Community = 'private', [int]$Port = 161) {
    $zero = New-Tlv 2 @(0)
    $bytes = [Text.Encoding]::UTF8.GetBytes($Value)
    if ($bytes.Length -gt 255) { $bytes = $bytes[0..254] }
    $binding = New-Tlv 0x30 ([byte[]]((New-Tlv 6 (ConvertTo-OidBytes $Oid)) + (New-Tlv 4 $bytes)))
    $pdu = New-Tlv 0xA3 ([byte[]]((New-Tlv 2 @(1)) + $zero + $zero + (New-Tlv 0x30 $binding)))
    $msg = New-Tlv 0x30 ([byte[]]($zero + (New-Tlv 4 ([Text.Encoding]::ASCII.GetBytes($Community))) + $pdu))
    $result = Send-SnmpMessage $Address $Port $msg
    # A successful SET's reply echoes the value back (tag 4, decoded as a string); an SNMP
    # error or a timed-out/unreachable send both come back as $null from Send-SnmpMessage.
    $null -ne $result
}

function Send-SnmpMessage([string]$Address, [int]$Port, [byte[]]$Msg) {
    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = 2000
        $udp.Connect($Address, $Port)
        [void]$udp.Send($Msg, $Msg.Length)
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
        return $true  # e.g. a successful SET response with no readable payload type above
    } catch { return $null } finally { $udp.Close() }
}

function Send-RawPrint([string]$Address, [int]$Port, [byte[]]$Data) {
    $client = New-Object System.Net.Sockets.TcpClient
    $client.Connect($Address, $Port)
    $stream = $client.GetStream()
    $stream.Write($Data, 0, $Data.Length)
    $stream.Flush()
    $client.Close()
    $true
}

function Send-LprPrint([string]$Address, [string]$Queue, [byte[]]$Data, [string]$JobName) {
    $client = New-Object System.Net.Sockets.TcpClient
    $client.Connect($Address, 515)
    $stream = $client.GetStream()
    $host_ = $env:COMPUTERNAME
    $readAck = { $b = New-Object byte[] 1; [void]$stream.Read($b, 0, 1); if ($b[0] -ne 0) { throw 'LPR rejected' } }
    $send = { param($bytes) $stream.Write($bytes, 0, $bytes.Length); $stream.Flush() }
    $c02 = [char]2; $c03 = [char]3
    & $send ([Text.Encoding]::ASCII.GetBytes("$c02$Queue`n")); & $readAck
    $control = [Text.Encoding]::ASCII.GetBytes("H$host_`nPprintdeploy`nJ$JobName`nldfA001$host_`nUdfA001$host_`nN$JobName`n")
    & $send ([Text.Encoding]::ASCII.GetBytes("$c02$($control.Length) cfA001$host_`n")); & $readAck
    & $send ($control + [byte]0); & $readAck
    & $send ([Text.Encoding]::ASCII.GetBytes("$c03$($Data.Length) dfA001$host_`n")); & $readAck
    & $send ($Data + [byte]0); & $readAck
    $client.Close()
    $true
}

function Invoke-RelayJob($Job) {
    $a = $Job.args
    try {
        switch ($Job.op) {
            'snmp_get' { @{ result = Get-SnmpValue $a.address $a.oid $a.community } }
            'snmp_set' { @{ result = Set-SnmpString $a.address $a.oid $a.value $a.community } }
            'tcp_check' {
                $client = New-Object System.Net.Sockets.TcpClient
                $ok = $client.ConnectAsync($a.address, [int]$a.port).Wait(1500)
                $client.Close()
                @{ result = $ok }
            }
            'raw_print' { @{ result = Send-RawPrint $a.address ([int]$a.port) ([Convert]::FromBase64String($a.data_b64)) } }
            'lpr_print' { @{ result = Send-LprPrint $a.address $a.queue ([Convert]::FromBase64String($a.data_b64)) $a.job_name } }
            default { @{ error = "Unknown op $($Job.op)" } }
        }
    } catch { @{ error = $_.Exception.Message } }
}

function Invoke-Relay {
    $dir = $PSScriptRoot
    $cfg = Get-Content (Join-Path $dir 'config.json') -Raw | ConvertFrom-Json
    $headers = @{ Authorization = "Bearer $($cfg.token)" }
    $device = $env:COMPUTERNAME
    $until = (Get-Date).AddSeconds(55)
    while ((Get-Date) -lt $until) {
        try {
            $job = Invoke-RestMethod -Uri "$($cfg.url)/api/agent/relay/claim?device=$device" -Headers $headers -TimeoutSec 10
            if ($job -and $job.id) {
                $outcome = Invoke-RelayJob $job
                Invoke-RestMethod -Uri "$($cfg.url)/api/agent/relay/$($job.id)/complete" -Method Post -Headers $headers `
                    -ContentType 'application/json' -Body ($outcome | ConvertTo-Json -Compress) -TimeoutSec 10 | Out-Null
                continue  # check again right away in case more are queued
            }
        } catch { }
        Start-Sleep -Seconds 3
    }
}

Invoke-Relay
