$mark = Get-ItemProperty 'HKLM:\SOFTWARE\PrintDeploy\Discovery' -ErrorAction SilentlyContinue
if ($mark.Revision -ne '__CONFIG__' -or -not (Get-ScheduledTask -TaskName 'PrintDeploy-Discovery' -ErrorAction SilentlyContinue)) { exit 1 }
Write-Output 'Detected'
exit 0
