# Removes the Beacon endpoint on Windows.
#
# Called by the MSI's uninstall custom action, and usable directly for fleet tooling.
#
# Configuration and logs survive by default. That is the same retention contract the Debian packaging
# follows: removing the product should not destroy an operator's settings or the telemetry they have
# collected, because an uninstall is often the first half of an upgrade or a reinstall. Set
# BEACON_PURGE=1 to remove them, which is the deliberate, separate act.
#
# Keeping them takes more than passing --keep-config, and the flag's name is genuinely misleading:
# it governs *harness* telemetry settings, not Beacon's own. `endpoint uninstall` removes everything
# recorded in its install manifest -- which includes config.json and otelcol.yaml -- unconditionally,
# because that is what uninstall means at the CLI level. So the files are set aside and put back, the
# same stash-and-restore packaging/linux/nfpm/preremove.sh performs and for the same reason.
#
# -UpgradingProductCode is the MSI's UPGRADINGPRODUCTCODE: set only when this removal is the first
# half of a major upgrade. The script then sets BEACON_PACKAGE_UPGRADE=1 for `endpoint uninstall`,
# so an edition that keeps state across upgrades (the enterprise edition keeps enforcement on) can
# tell an upgrade from a removal. A removal passes an empty value.
#
# -Rollback is the MSI's BEACON_ROLLBACK, which beacon's self-updater sets to 1 when it removes a
# package whose update failed before reinstalling the previous one. That removal is also the first
# half of an upgrade, so it is treated as one.
[CmdletBinding()]
param(
    [string]$UpgradingProductCode = '',
    [string]$Rollback = ''
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'package-common.ps1')
Open-BeaconPackageLog 'uninstall'

# Long enough for `endpoint uninstall` to stop the service (it waits up to 20 seconds for a graceful
# stop) and remove what it installed. The bound exists because this action also runs at the start of
# every upgrade, where a call that never returns holds the upgrade open indefinitely.
$uninstallTimeoutSeconds = 180

# Makes sure the collector is no longer running, for when `endpoint uninstall` could not finish.
#
# A stopped collector is the one thing the MSI cannot proceed without: it cannot replace or remove
# beacon-otelcol.exe while the service holds it open, and an upgrade that carried on regardless would
# defer the replacement to a reboot or keep running the old collector. The registration goes too, so
# a removal leaves no service pointing at a deleted binary; an upgrade's install action registers it
# again.
function Stop-BeaconService {
    param([string]$Name, [string]$Executable)
    # Best effort throughout: sc.exe reports a service that is already gone on stderr, which the
    # script's 'Stop' preference would otherwise turn into a failed uninstall.
    $ErrorActionPreference = 'Continue'
    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $service) { return }
    if ($service.Status -ne 'Stopped') {
        Write-BeaconPackageLog "stopping the $Name service directly"
        & sc.exe stop $Name 2>&1 | ForEach-Object { Write-BeaconPackageLog "  $_" }
        try {
            $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        } catch {
            Write-BeaconPackageLog "the $Name service did not stop within 30s"
        }
    }
    $processName = [System.IO.Path]::GetFileNameWithoutExtension($Executable)
    Get-Process -Name $processName -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -eq $Executable } |
        ForEach-Object {
            Write-BeaconPackageLog "terminating $processName process $($_.Id)"
            Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
        }
    & sc.exe delete $Name 2>&1 | ForEach-Object { Write-BeaconPackageLog "  $_" }
    $global:LASTEXITCODE = 0
}

# The services that hold a file the package is about to remove or replace: the collector, the
# Sentinel and Beacon Cloud forwarders' Vector when they are set up, and beacon-netd when it is
# enabled. `endpoint uninstall --keep-config` keeps a Beacon Cloud connection's state and removes
# only its service, which the install action of an upgrade registers again; during an upgrade it does
# the same for beacon-netd (its trust, proxy settings and state stay).
function Stop-BeaconServices {
    param([string]$InstallRoot)
    Stop-BeaconService -Name 'BeaconCollector' -Executable (Join-Path $InstallRoot 'bin\beacon-otelcol.exe')
    Stop-BeaconService -Name 'BeaconSentinelForwarder' -Executable (Join-Path $InstallRoot 'bin\vector.exe')
    Stop-BeaconService -Name 'BeaconVectorForwarder' -Executable (Join-Path $InstallRoot 'bin\vector.exe')
    Stop-BeaconService -Name 'BeaconAsymptoteForwarder' -Executable (Join-Path $InstallRoot 'bin\vector.exe')
    Stop-BeaconService -Name 'BeaconNetd' -Executable (Join-Path $InstallRoot 'bin\beacon-netd.exe')
}

# Ends the user-mode collectors and Beacon Cloud forwarders still running the package's own
# beacon-otelcol.exe or vector.exe. Windows has no per-user service manager, so a user-mode endpoint
# runs them as plain processes in that person's session, and nothing `endpoint uninstall --system`
# does reaches them; the package could then neither replace nor remove those files. Only processes
# whose image is this package's binary are touched, whichever account runs them. They come back at
# that person's next `beacon endpoint repair` or install, which restarts them.
function Stop-BeaconUserProcesses {
    param([string]$InstallRoot)
    $ErrorActionPreference = 'Continue'
    foreach ($binary in @('beacon-otelcol.exe', 'vector.exe')) {
        $image = Join-Path $InstallRoot "bin\$binary"
        $processName = [System.IO.Path]::GetFileNameWithoutExtension($binary)
        Get-Process -Name $processName -ErrorAction SilentlyContinue |
            Where-Object { $_.Path -and ($_.Path -eq $image) } |
            ForEach-Object {
                Write-BeaconPackageLog "terminating $processName process $($_.Id), which runs $image"
                Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
            }
    }
}

# Removes the Task Scheduler tasks of Beacon's scheduled jobs (the inventory heartbeat and the session
# sync) that run this package's beacon.exe.
#
# A system endpoint's tasks are named BeaconInventory and BeaconSessionSync, and `endpoint uninstall
# --system` deletes them; this is the fallback for when it could not finish. A user-mode endpoint's
# tasks carry the account (BeaconInventory.DOMAIN_name), and nothing `endpoint uninstall --system`
# does reaches them, so on a removal they would go on starting a beacon.exe that no longer exists.
# -IncludeUserTasks removes those too, but only the ones whose action runs this package's beacon.exe:
# a person's own beacon from elsewhere keeps its tasks. An upgrade keeps them, since the path they run
# is the one the new version installs.
function Remove-BeaconScheduledTasks {
    param([string]$Beacon, [switch]$IncludeUserTasks)
    $ErrorActionPreference = 'Continue'
    if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) { return }
    Get-ScheduledTask -TaskPath '\' -ErrorAction SilentlyContinue |
        Where-Object { $_.TaskName -match '^Beacon(Inventory|SessionSync)(\..+)?$' } |
        Where-Object {
            $isSystemTask = $_.TaskName -notmatch '\.'
            $runsPackage = @($_.Actions | Where-Object {
                # Windows paths compare without regard to case, and a user task's path is the one
                # beacon was launched by, so both checks ignore it (String.Contains would not).
                ($_.Execute -eq $Beacon) -or ($_.Arguments -and $_.Arguments.IndexOf($Beacon, [StringComparison]::OrdinalIgnoreCase) -ge 0)
            }).Count -gt 0
            ($isSystemTask -or $IncludeUserTasks) -and $runsPackage
        } |
        ForEach-Object {
            Write-BeaconPackageLog "removing the scheduled task $($_.TaskName), which runs $Beacon"
            Unregister-ScheduledTask -TaskName $_.TaskName -TaskPath '\' -Confirm:$false -ErrorAction SilentlyContinue
        }
}

function Get-EnvOrDefault {
    param([string]$Name, [string]$Default)
    $value = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($value)) { return $Default }
    return $value
}

$installRoot = Get-EnvOrDefault 'BEACON_INSTALL_ROOT' (Join-Path $env:ProgramFiles 'Beacon')
$beaconBin = Get-EnvOrDefault 'BEACON_BIN' (Join-Path $installRoot 'bin\beacon.exe')
$purge = Get-EnvOrDefault 'BEACON_PURGE' '0'
# A package follows this removal: the upgrade's new one, or the previous one a rollback reinstalls.
$reinstalling = (-not [string]::IsNullOrWhiteSpace($UpgradingProductCode)) -or ($Rollback -eq '1')
if ($reinstalling) {
    # Inherited by the bounded `endpoint uninstall` below (ProcessStartInfo copies this environment).
    $env:BEACON_PACKAGE_UPGRADE = '1'
    if ($Rollback -eq '1') {
        Write-BeaconPackageLog "beacon: removing a failed update; the previous version is reinstalled next"
    } else {
        Write-BeaconPackageLog "beacon: removing the previous version as part of an upgrade to $UpgradingProductCode"
    }
}

if (-not (Test-Path -LiteralPath $beaconBin)) {
    # Nothing to do, and not an error. An uninstall must not fail because the thing it removes is
    # already gone -- a failed uninstall custom action leaves the MSI half-removed, which is a worse
    # state than either finishing or never starting.
    Write-BeaconPackageLog "beacon: $beaconBin is not present; nothing to uninstall"
    Close-BeaconPackageLog
    exit 0
}

$configDir = Join-Path $env:ProgramData 'Beacon\Endpoint'
$retained = @('config.json', 'otelcol.yaml', 'otlp-forward-headers.json')

# A file `beacon endpoint install --system` wrote with a protected DACL (SYSTEM and Administrators
# only, because it holds a credential: a HEC token, the OTLP forward's headers) has to come back with
# that DACL. Copy-Item would give the copy what the destination directory passes on, which every
# user can read. So such a file is copied into a new file created with the original descriptor --
# set by the creation itself, so there is no moment anyone else could open it -- and renamed into
# place. Other files keep the plain copy.
$protected = @{}
function Copy-Retained([string]$source, [string]$destination, [string]$sddl) {
    if (-not $sddl) {
        Copy-Item -LiteralPath $source -Destination $destination -Force
        return
    }
    $security = New-Object System.Security.AccessControl.FileSecurity
    $security.SetSecurityDescriptorSddlForm($sddl)
    $partial = "$destination.restoring"
    Remove-Item -LiteralPath $partial -Force -ErrorAction SilentlyContinue
    $bytes = [System.IO.File]::ReadAllBytes($source)
    if ($PSVersionTable.PSEdition -eq 'Core') {
        # PowerShell 7 (.NET) has no File.Create overload that takes a FileSecurity; the extension
        # method is its equivalent, still setting the descriptor as the file is created.
        Add-Type -AssemblyName System.IO.FileSystem.AccessControl -ErrorAction SilentlyContinue
        $stream = [System.IO.FileSystemAclExtensions]::Create(
            [System.IO.FileInfo]::new($partial), [System.IO.FileMode]::CreateNew,
            [System.Security.AccessControl.FileSystemRights]::Write, [System.IO.FileShare]::None,
            4096, [System.IO.FileOptions]::None, $security)
    } else {
        # Windows PowerShell 5.1 (.NET Framework), which the MSI runs.
        $stream = [System.IO.File]::Create($partial, 4096, [System.IO.FileOptions]::None, $security)
    }
    try {
        $stream.Write($bytes, 0, $bytes.Length)
    } finally {
        $stream.Close()
    }
    Move-Item -LiteralPath $partial -Destination $destination -Force
}

$stash = $null
if ($purge -ne '1') {
    $stash = Join-Path ([System.IO.Path]::GetTempPath()) ("beacon-uninstall-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $stash | Out-Null
    foreach ($name in $retained) {
        $source = Join-Path $configDir $name
        if (Test-Path -LiteralPath $source) {
            $acl = Get-Acl -LiteralPath $source
            if ($acl.AreAccessRulesProtected) {
                $protected[$name] = $acl.Sddl
            }
            Copy-Retained $source (Join-Path $stash $name) $protected[$name]
        }
    }
    Write-BeaconPackageLog "beacon: removing the endpoint, keeping configuration and logs (set BEACON_PURGE=1 to remove them)"
} else {
    Write-BeaconPackageLog "beacon: removing the endpoint, configuration and logs"
}

$uninstallArgs = @('endpoint', 'uninstall', '--system')
if ($purge -ne '1') {
    # --keep-logs does what its name says. --keep-config is passed for the harness settings it does
    # govern; the stash above is what actually preserves Beacon's own configuration.
    $uninstallArgs += @('--keep-logs', '--keep-config')
}

$code = Invoke-BeaconBounded -Beacon $beaconBin -Arguments $uninstallArgs -TimeoutSeconds $uninstallTimeoutSeconds
if ($code -eq $script:BeaconTimeoutExitCode) {
    # Stopped, not waited on. A removal that hangs is worse for the person running it than one that
    # finishes with the collector forced down, and the package log records what happened.
    Stop-BeaconServices -InstallRoot $installRoot
} elseif ($code -ne 0) {
    # Reported, not thrown. The service and its registration are what matter here, and `endpoint
    # uninstall` is idempotent -- so a non-zero exit is worth surfacing but not worth wedging an MSI
    # removal over. A user who cannot uninstall the package has a worse problem than a leftover file.
    Write-BeaconPackageLog "beacon: endpoint uninstall exited $code; check 'beacon endpoint status --system'"
}
# beacon-netd's state outlives `endpoint uninstall` on a removal only when its disable did not finish
# (or never ran: a timeout), which leaves its CA trusted or the machine's proxy settings pointing at
# a port nothing will answer on. The removal is about to delete the beacon.exe that could undo that,
# so it tries once more here. An upgrade keeps beacon-netd enabled on purpose: only its service goes.
$netdState = Join-Path $env:ProgramData 'Beacon\Endpoint\netd'
if ((-not $reinstalling) -and (Test-Path -LiteralPath $netdState)) {
    Write-BeaconPackageLog "beacon: beacon-netd is still set up; disabling it before the package is removed"
    $netdCode = Invoke-BeaconBounded -Beacon $beaconBin -Arguments @('endpoint', 'proxy', 'disable', '--system') -TimeoutSeconds 90
    if ($netdCode -ne 0) {
        Write-BeaconPackageLog "beacon: 'beacon endpoint proxy disable --system' exited $netdCode; beacon-netd's certificate authority or proxy settings may remain (see $netdState)"
    }
    Stop-BeaconService -Name 'BeaconNetd' -Executable (Join-Path $installRoot 'bin\beacon-netd.exe')
}
# After `endpoint uninstall`, which has stopped the services, so what is left running the package's
# binaries is a user-mode endpoint's.
Stop-BeaconUserProcesses -InstallRoot $installRoot
# The system tasks are `endpoint uninstall`'s to remove; this catches what a timed-out or failed run
# left. A removal also takes the user-mode tasks that would start the package's beacon.exe once it
# is gone; an upgrade keeps them, since they run the path the new version installs.
if (-not $reinstalling) {
    Remove-BeaconScheduledTasks -Beacon $beaconBin -IncludeUserTasks
} else {
    Remove-BeaconScheduledTasks -Beacon $beaconBin
}

if ($null -ne $stash) {
    try {
        $restored = 0
        foreach ($name in $retained) {
            $saved = Join-Path $stash $name
            if (Test-Path -LiteralPath $saved) {
                New-Item -ItemType Directory -Force -Path $configDir | Out-Null
                Copy-Retained $saved (Join-Path $configDir $name) $protected[$name]
                $restored++
            }
        }
        if ($restored -gt 0) {
            Write-BeaconPackageLog "beacon: restored $restored configuration file(s) to $configDir"
        }
    } finally {
        Remove-Item -LiteralPath $stash -Recurse -Force -ErrorAction SilentlyContinue
    }
} else {
    # The purge half of the contract, matching postremove.sh: what was deliberately kept above is
    # exactly what a purge is for removing. One recursive delete covers the logs too, because the
    # system log directory lives under this one on Windows -- there is no /var/log equivalent to
    # remove separately.
    Remove-Item -LiteralPath $configDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-BeaconPackageLog "beacon: endpoint removed"
Close-BeaconPackageLog
