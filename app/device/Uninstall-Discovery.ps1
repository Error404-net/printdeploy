if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    & "$env:windir\SysNative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath
    exit $LASTEXITCODE
}
Unregister-ScheduledTask -TaskName 'PrintDeploy-Discovery' -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'PrintDeploy-Relay' -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item (Join-Path $env:ProgramData 'PrintDeployDiscovery') -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item 'HKLM:\SOFTWARE\PrintDeploy\Discovery' -Recurse -Force -ErrorAction SilentlyContinue
exit 0
