if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    & "$env:windir\SysNative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath
    exit $LASTEXITCODE
}
$ErrorActionPreference = 'Stop'
try {
    $c = Get-Content "$PSScriptRoot\printer.json" -Raw -Encoding UTF8 | ConvertFrom-Json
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
        Remove-Item $key -Recurse -Force
    }
    Unregister-ScheduledTask -TaskName "PrintDeploy-Follow-$($c.id)" -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item (Join-Path $env:ProgramData "PrintDeploy\Follow\$($c.id)") -Recurse -Force -ErrorAction SilentlyContinue
    exit 0
} catch {
    Write-Host "ERROR: $($_.Exception.Message)"
    exit 1
}
