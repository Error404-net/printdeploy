$c = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__CONFIG__')) | ConvertFrom-Json
$mark = Get-ItemProperty "HKLM:\SOFTWARE\PrintDeploy\$($c.id)" -ErrorAction SilentlyContinue
if ($mark.Revision -ne $c.revision -or -not (Get-Printer -Name $c.name -ErrorAction SilentlyContinue)) { exit 1 }
Write-Output 'Detected'
exit 0
