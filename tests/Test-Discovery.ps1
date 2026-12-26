# Exercises the agent's SNMP, port check and scan-range functions against local fakes.
$root = Split-Path $PSScriptRoot
$fail = 0
function Check($label, $ok) { if ($ok) { "PASS  $label" } else { "FAIL  $label"; $script:fail++ } }
. "$root/app/device/Discovery.ps1"

$agent = @'
import socket, sys
sys.path.insert(0, sys.argv[1])
from app import query
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0))
t = socket.socket(); t.bind(("127.0.0.1", 0)); t.listen()
print(s.getsockname()[1], t.getsockname()[1], flush=True)
s.settimeout(20)
for tag, value in ((4, b"Acme Label 100 " * 12), (0x41, b"\x01\x86\xa0")):
    data, who = s.recvfrom(4096)
    zero = query.tlv(2, b"\0")
    bind = query.tlv(0x30, query.tlv(0x30, query.tlv(6, query.encode_oid("1.3.6.1.2.1.43.5.1.1.17.1")) + query.tlv(tag, value)))
    pdu = query.tlv(0xA2, query.tlv(2, b"\1") + zero + zero + bind)
    s.sendto(query.tlv(0x30, zero + query.tlv(4, b"public") + pdu), who)
'@
$psi = New-Object Diagnostics.ProcessStartInfo 'python3'
$psi.ArgumentList.Add('-c'); $psi.ArgumentList.Add($agent); $psi.ArgumentList.Add($root); $psi.RedirectStandardOutput = $true
$proc = [Diagnostics.Process]::Start($psi)
$udp, $tcp = [int[]]$proc.StandardOutput.ReadLine().Split(' ')

$open = Find-OpenPorts @('127.0.0.1') @($tcp, 1)
Check 'open port found, closed ignored' (@($open['127.0.0.1']).Count -eq 1 -and @($open['127.0.0.1'])[0] -eq $tcp)
Check 'snmp long string' ((Get-SnmpValue 127.0.0.1 '1.3.6.1.2.1.43.5.1.1.17.1' 'public' $udp) -eq ('Acme Label 100 ' * 12).Trim())
Check 'snmp counter' ((Get-SnmpValue 127.0.0.1 '1.3.6.1.2.1.43.10.2.1.4.1.1' 'public' $udp) -eq 100000)
$t = @(Get-ScanTargets '10.1.2.50' 16 @())
Check 'scan clamped to /24' ($t.Count -eq 253 -and $t[0] -eq '10.1.2.1' -and $t[-1] -eq '10.1.2.254')
Check 'public address never scanned' (@(Get-ScanTargets '8.8.8.8' 24 @()).Count -eq 0)
Check 'outside allowed subnets not scanned' (@(Get-ScanTargets '10.1.2.50' 24 @('10.9.0.0/16')).Count -eq 0)
$xml = '<Event><UserData><DocumentPrinted><Param1>1</Param1><Param2>secret.docx</Param2><Param3>jo</Param3><Param4>PC</Param4><Param5>Dock</Param5><Param6>p</Param6><Param7>10</Param7><Param8>4</Param8></DocumentPrinted></UserData></Event>'
$ev = [pscustomobject]@{ RecordId = 9; TimeCreated = Get-Date }
$ev | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $xml }
$job = ConvertFrom-PrintEvent $ev
Check 'print event parsed without document name' ($job.user -eq 'jo' -and $job.pages -eq 4 -and $job.printer -eq 'Dock' -and ($job.Values -notcontains 'secret.docx'))
if (-not $proc.HasExited) { $proc.Kill() }
"$fail failure(s)"; exit $fail
