if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    & "$env:windir\SysNative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath
    exit $LASTEXITCODE
}
$ErrorActionPreference = 'Stop'
try {
    $dir = Join-Path $env:ProgramData 'PrintDeployDiscovery'
    if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
    New-Item $dir -ItemType Directory | Out-Null
    # Holds the reporting token and a script run as SYSTEM: administrators and SYSTEM only.
    & icacls.exe $dir /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not secure the folder.' }
    Copy-Item "$PSScriptRoot\Discovery.ps1", "$PSScriptRoot\Relay.ps1", "$PSScriptRoot\config.json" $dir

    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$dir\Discovery.ps1`""
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours 1) -RandomDelay (New-TimeSpan -Minutes 20)
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    Register-ScheduledTask -TaskName 'PrintDeploy-Discovery' -Action $action -Trigger $trigger -Settings $settings -User 'SYSTEM' -Force | Out-Null

    # Separate, much tighter schedule: lets this machine relay SNMP/reachability checks for
    # printers the server itself cannot reach. Runs for ~55s every minute, then exits, so it
    # stays a normal scheduled task rather than a standing background service.
    $relayAction = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$dir\Relay.ps1`""
    $relayTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration ([TimeSpan]::MaxValue)
    Register-ScheduledTask -TaskName 'PrintDeploy-Relay' -Action $relayAction -Trigger $relayTrigger -Settings $settings -User 'SYSTEM' -Force | Out-Null

    $key = 'HKLM:\SOFTWARE\PrintDeploy\Discovery'
    if (-not (Test-Path $key)) { New-Item $key -Force | Out-Null }
    Set-ItemProperty $key -Name Revision -Value (Get-Content "$dir\config.json" -Raw | ConvertFrom-Json).revision
    exit 0
} catch {
    Write-Host "ERROR: $($_.Exception.Message)"
    exit 1
}
