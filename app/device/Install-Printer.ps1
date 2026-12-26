# Installs the printer described by printer.json next to this script. Windows PowerShell 5.1.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    & "$env:windir\SysNative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath
    exit $LASTEXITCODE
}
$ErrorActionPreference = 'Stop'
try {
    $c = Get-Content "$PSScriptRoot\printer.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    $key = "HKLM:\SOFTWARE\PrintDeploy\$($c.id)"

    # A policy-set address/port/queue (Intune Configuration Profile, see setup/PrintDeploy.admx)
    # overrides the baked-in one, so an admin can redirect an already-deployed printer without
    # republishing its app. Value name is the printer's id; value is "address" or "address,port"
    # (raw) or "address,queue" (LPR).
    $override = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\PrintDeploy\Overrides' -ErrorAction SilentlyContinue).($c.id)
    if ($override) {
        $parts = $override -split ',', 2
        $c.address = $parts[0].Trim()
        if ($parts.Count -gt 1 -and $parts[1].Trim()) {
            if ($c.protocol -eq 'lpr') { $c.queue = $parts[1].Trim() } else { $c.port = [int]$parts[1].Trim() }
        }
    }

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

    # Output profiles: extra named queues sharing this printer's port and driver, with their own
    # print-ticket defaults via the built-in Set-PrintConfiguration cmdlet -- driver-agnostic,
    # unlike a vendor's own SetPrinterDataEx. A field left blank on a preset keeps the driver's
    # own default rather than forcing one.
    $wanted = @()
    foreach ($preset in $c.presets) {
        $pname = "$($c.name) ($($preset.name))"
        $wanted += $pname
        if (Get-Printer -Name $pname -ErrorAction SilentlyContinue) {
            Set-Printer -Name $pname -PortName $port -DriverName $c.model
        } else {
            Add-Printer -Name $pname -PortName $port -DriverName $c.model
        }
        $ticket = @{ PrinterName = $pname }
        if ($preset.duplex) { $ticket.DuplexingMode = $preset.duplex }
        if ($null -ne $preset.color) { $ticket.Color = $preset.color }
        if ($null -ne $preset.collate) { $ticket.Collate = $preset.collate }
        Set-PrintConfiguration @ticket
    }
    $prevPresets = @((Get-ItemProperty $key -ErrorAction SilentlyContinue).Presets -split ',' | Where-Object { $_ })
    foreach ($stale in $prevPresets) {
        if ($stale -notin $wanted) { Remove-Printer -Name $stale -ErrorAction SilentlyContinue }
    }
    Set-ItemProperty $key -Name Presets -Value ($wanted -join ',')

    # Only a subnet-targeted printer needs the roaming check -- one with no subnets stays
    # installed everywhere, so there is nowhere for it to "leave".
    if ($c.subnets -and $c.subnets.Count -gt 0) {
        $taskName = "PrintDeploy-Follow-$($c.id)"
        if (-not (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue)) {
            $dir = Join-Path $env:ProgramData "PrintDeploy\Follow\$($c.id)"
            New-Item $dir -ItemType Directory -Force | Out-Null
            Copy-Item "$PSScriptRoot\Follow.ps1", "$PSScriptRoot\printer.json" $dir -Force
            $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$dir\Follow.ps1`""
            $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Minutes 15) -RepetitionDuration ([TimeSpan]::MaxValue)
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
            Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -User 'SYSTEM' -Force | Out-Null
        } else {
            # A republish can change the subnet list or the printer's own address -- refresh the
            # copy Follow.ps1 actually reads, not just the one next to this install script.
            Copy-Item "$PSScriptRoot\printer.json" (Join-Path $env:ProgramData "PrintDeploy\Follow\$($c.id)") -Force
        }
    }

    Write-Host "Installed '$($c.name)' on $port"
    exit 0
} catch {
    Write-Host "ERROR: $($_.Exception.Message)"
    exit 1
}
