# Installs the printer described by printer.json next to this script. Windows PowerShell 5.1.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    & "$env:windir\SysNative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath
    exit $LASTEXITCODE
}
$ErrorActionPreference = 'Stop'
try {
    $c = Get-Content "$PSScriptRoot\printer.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    $key = "HKLM:\SOFTWARE\PrintDeploy\$($c.id)"

    Set-Service Spooler -StartupType Automatic
    Start-Service Spooler
    if (-not (Get-PrinterDriver -Name $c.model -ErrorAction SilentlyContinue)) {
        & "$env:windir\System32\pnputil.exe" /add-driver "$PSScriptRoot\Driver\*.inf" /subdirs | Out-Host
        if ($LASTEXITCODE -notin 0, 259, 3010) { throw "pnputil failed with exit code $LASTEXITCODE" }
        Add-PrinterDriver -Name $c.model
    }

    if ($c.protocol -eq 'lpr') { $port = "PD_LPR_$($c.address)_$($c.queue)" }
    else { $port = "PD_$($c.address)_$($c.port)" }
    if (-not (Get-PrinterPort -Name $port -ErrorAction SilentlyContinue)) {
        if ($c.protocol -eq 'lpr') { Add-PrinterPort -Name $port -LprHostAddress $c.address -LprQueueName $c.queue }
        else { Add-PrinterPort -Name $port -PrinterHostAddress $c.address -PortNumber $c.port }
    }

    # Remove the previous queue if the printer was renamed.
    $old = (Get-ItemProperty $key -ErrorAction SilentlyContinue).Name
    if ($old -and $old -ne $c.name) { Remove-Printer -Name $old -ErrorAction SilentlyContinue }

    if (Get-Printer -Name $c.name -ErrorAction SilentlyContinue) {
        Set-Printer -Name $c.name -PortName $port -DriverName $c.model
    } else {
        Add-Printer -Name $c.name -PortName $port -DriverName $c.model
    }
    if (-not (Test-Path $key)) { New-Item $key -Force | Out-Null }
    Set-ItemProperty $key -Name Name -Value $c.name
    Set-ItemProperty $key -Name Revision -Value $c.revision
    Write-Host "Installed '$($c.name)' on $port"
    exit 0
} catch {
    Write-Host "ERROR: $($_.Exception.Message)"
    exit 1
}
