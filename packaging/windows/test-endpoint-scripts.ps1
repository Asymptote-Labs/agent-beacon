# Validates the Windows packaging scripts without installing anything.
#
# The counterpart of packaging/macos/test-endpoint-scripts.sh, and it exists for the same reason: a
# packaging script only runs during an install, so a syntax error in one is invisible until someone
# installs the package -- at which point it fails inside an MSI custom action, where the diagnostic a
# user sees is a rollback and an error code.
#
# Parsing is most of the value here. PowerShell parses a whole file before executing any of it, so an
# unbalanced brace anywhere means nothing runs at all.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$failures = 0

function Fail {
    param([string]$Message)
    Write-Error $Message
    $script:failures++
}

$scripts = @('install-endpoint.ps1', 'uninstall-endpoint.ps1', 'package-common.ps1', 'build-msi.ps1', 'fetch-vector.ps1', 'smoke-restricted-log.ps1', 'smoke-sentinel-forwarder.ps1')
foreach ($name in $scripts) {
    $path = Join-Path $scriptDir $name
    if (-not (Test-Path -LiteralPath $path)) {
        Fail "missing script: $name"
        continue
    }
    $tokens = $null
    $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors) | Out-Null
    if ($errors -and $errors.Count -gt 0) {
        foreach ($parseError in $errors) { Write-Output "  $($parseError.Extent.StartLineNumber): $($parseError.Message)" }
        Fail "$name does not parse"
    } else {
        Write-Output "ok: $name parses"
    }
}

# The install and uninstall contracts, asserted as text rather than by running them: both need
# elevation and a real machine, and what matters here is that the flags have not drifted from what
# the other platforms' scripts pass.
$install = Get-Content -Raw -LiteralPath (Join-Path $scriptDir 'install-endpoint.ps1')
foreach ($needle in @('endpoint', 'install', '--system', 'user-config', 'repair-installed')) {
    if ($install -notmatch [regex]::Escape($needle)) {
        Fail "install-endpoint.ps1 no longer references '$needle'"
    }
}
# BEACON_LOG_ACCESS is the one contract for the log access mode across all three platforms' scripts.
if ($install -notmatch "BEACON_LOG_ACCESS" -or $install -notmatch [regex]::Escape("'--log-access'")) {
    Fail "install-endpoint.ps1 no longer passes BEACON_LOG_ACCESS on as --log-access"
}
# BEACON_LOG_READERS is the readers list on all three platforms, and the policy key is where Windows
# fleet tooling sets every install setting, as /etc/default/beacon and the com.beacon.endpoint managed
# preferences are on Linux and macOS.
if ($install -notmatch "BEACON_LOG_READERS" -or $install -notmatch [regex]::Escape("'--log-readers'")) {
    Fail "install-endpoint.ps1 no longer passes BEACON_LOG_READERS on as --log-readers"
}
# BEACON_NO_START accepts 1, true and yes, like the macOS and Linux scripts: a
# configuration manager that writes true or yes must not silently lose the setting.
if ($install -notmatch [regex]::Escape("-in @('1', 'true', 'yes')")) {
    Fail "install-endpoint.ps1 no longer accepts true/yes for BEACON_NO_START"
}
if ($install -notmatch [regex]::Escape('HKLM:\SOFTWARE\Policies\Beacon\Endpoint')) {
    Fail "install-endpoint.ps1 no longer reads install settings from the HKLM:\SOFTWARE\Policies\Beacon\Endpoint policy key"
}
# The first-install restricted default applies only where the collector is a Windows service, as on
# Linux only where it is a systemd one: a supervised collector (BEACON_SERVICE=none) is restarted by
# nothing, so a restricted log there would spool every hook event while it is down.
if ($install -notmatch [regex]::Escape('$firstInstall -and $windowsService')) {
    Fail "install-endpoint.ps1 must default a first install to restricted only when the collector is a Windows service"
}
if ($install -notmatch [regex]::Escape("@('', 'auto', 'windows-service', 'windows', 'scm')")) {
    Fail "install-endpoint.ps1 no longer lists the --service values that resolve to the Service Control Manager"
}
# Only a person at the installer's full interface may be added implicitly, which the script can tell
# only from the UILevel the MSI passes it.
$wxs = Get-Content -Raw -LiteralPath (Join-Path $scriptDir 'beacon.wxs')
if ($wxs -notmatch [regex]::Escape('-UiLevel &quot;[UILevel]&quot;')) {
    Fail "beacon.wxs no longer passes [UILevel] to install-endpoint.ps1"
}
# BEACON_DASHBOARD is the administrator's dashboard switch, the same contract on all three platforms.
if ($install -notmatch "BEACON_DASHBOARD" -or $install -notmatch [regex]::Escape("'--dashboard'")) {
    Fail "install-endpoint.ps1 no longer passes BEACON_DASHBOARD on as --dashboard"
}
# BEACON_SPLUNK_* and BEACON_FALCON_* are the HEC destinations on all three platforms, and the
# policy key is where Windows fleet tooling sets them, as /etc/default/beacon and the
# com.beacon.endpoint managed preferences are on Linux and macOS.
foreach ($pair in @(
    @('BEACON_SPLUNK_HEC_ENDPOINT', '--splunk-hec-endpoint'),
    @('BEACON_SPLUNK_HEC_TOKEN', '--splunk-hec-token'),
    @('BEACON_SPLUNK_INDEX', '--splunk-index'),
    @('BEACON_SPLUNK_SOURCE', '--splunk-source'),
    @('BEACON_SPLUNK_SOURCETYPE', '--splunk-sourcetype'),
    @('BEACON_SPLUNK_INSECURE_SKIP_VERIFY', '--splunk-insecure-skip-verify'),
    @('BEACON_SPLUNK_CA_FILE', '--splunk-ca-file'),
    @('BEACON_FALCON_HEC_ENDPOINT', '--falcon-hec-endpoint'),
    @('BEACON_FALCON_HEC_TOKEN', '--falcon-hec-token'),
    @('BEACON_FALCON_INDEX', '--falcon-index'),
    @('BEACON_FALCON_SOURCE', '--falcon-source'),
    @('BEACON_FALCON_SOURCETYPE', '--falcon-sourcetype'),
    @('BEACON_FALCON_INSECURE_SKIP_VERIFY', '--falcon-insecure-skip-verify'),
    @('BEACON_FALCON_CA_FILE', '--falcon-ca-file')
)) {
    if ($install -notmatch $pair[0] -or $install -notmatch [regex]::Escape("'$($pair[1])'")) {
        Fail "install-endpoint.ps1 no longer passes $($pair[0]) on as $($pair[1])"
    }
}
# An unattended first install (below the installer's full interface) defaults the dashboard to
# disabled, whatever the service mode, as on Linux and macOS.
if ($install -notmatch [regex]::Escape("[string]::IsNullOrWhiteSpace(`$dashboard) -and `$firstInstall -and `$uiLevelValue -lt 4) { `$dashboard = 'disabled' }")) {
    Fail "install-endpoint.ps1 must default an unattended first install's dashboard to disabled"
}
# The step whose absence made the Linux package produce a healthy collector that captured nothing.
if ($install -notmatch 'repair-installed') {
    Fail "install-endpoint.ps1 must configure the interactive user's runtime, or the endpoint captures nothing"
}

$uninstall = Get-Content -Raw -LiteralPath (Join-Path $scriptDir 'uninstall-endpoint.ps1')
foreach ($needle in @('--keep-logs', '--keep-config', 'BEACON_PURGE')) {
    if ($uninstall -notmatch [regex]::Escape($needle)) {
        Fail "uninstall-endpoint.ps1 no longer honors '$needle'; removing the product must not destroy configuration or logs by default"
    }
}

# An upgrade removes the old product first, through this script. The MSI tells it so, and the script
# tells `endpoint uninstall` (BEACON_PACKAGE_UPGRADE), so an edition can keep its state across the
# upgrade (the enterprise edition keeps enforcement on) instead of treating it as a removal.
if ($wxs -notmatch [regex]::Escape('-UpgradingProductCode &quot;[UPGRADINGPRODUCTCODE]&quot;')) {
    Fail "beacon.wxs no longer passes [UPGRADINGPRODUCTCODE] to uninstall-endpoint.ps1"
}
if ($uninstall -notmatch [regex]::Escape("`$env:BEACON_PACKAGE_UPGRADE = '1'")) {
    Fail "uninstall-endpoint.ps1 no longer sets BEACON_PACKAGE_UPGRADE during an upgrade"
}

# A user-mode endpoint runs the package's beacon-otelcol.exe and vector.exe as plain processes that
# `endpoint uninstall --system` does not reach; left running they hold those files through an upgrade.
if ($uninstall -notmatch [regex]::Escape('Stop-BeaconUserProcesses -InstallRoot $installRoot')) {
    Fail "uninstall-endpoint.ps1 no longer stops user-mode processes running the package's binaries"
}
# Likewise the user-mode scheduled jobs' Task Scheduler tasks, which would keep starting a beacon.exe
# the removal deleted.
if ($uninstall -notmatch [regex]::Escape('Remove-BeaconScheduledTasks -Beacon $beaconBin -IncludeUserTasks')) {
    Fail "uninstall-endpoint.ps1 no longer removes the scheduled tasks that run the package's beacon.exe"
}
# A user task names beacon.exe by the path it was launched by, whose case can differ from the
# package's; String.Contains would miss it and leave the task starting a deleted binary.
if ($uninstall -notmatch [regex]::Escape('$_.Arguments.IndexOf($Beacon, [StringComparison]::OrdinalIgnoreCase)')) {
    Fail "uninstall-endpoint.ps1 no longer matches a scheduled task's beacon.exe path without regard to case"
}

# Every beacon.exe call a package script makes is bounded and logged (package-common.ps1). A bare
# `& $beaconBin` would bring back the failure that is for: a call that never returns holds msiexec,
# and the fleet tool behind it, open with no record of which step it was.
foreach ($name in @('install-endpoint.ps1', 'uninstall-endpoint.ps1')) {
    $text = Get-Content -Raw -LiteralPath (Join-Path $scriptDir $name)
    $code = ($text -split "`n" | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
    if ($code -notmatch [regex]::Escape("package-common.ps1")) {
        Fail "$name no longer dot-sources package-common.ps1"
    }
    if ($code -notmatch 'Invoke-BeaconBounded') {
        Fail "$name no longer runs beacon.exe through Invoke-BeaconBounded"
    }
    if ($code -match '&\s*\$beaconBin') {
        Fail "$name runs beacon.exe directly; use Invoke-BeaconBounded so the call is bounded and logged"
    }
}

# The helpers themselves. Quoting decides whether a path with a space reaches beacon.exe as one
# argument, so the cases are spelled out: Go parses the command line by the same rules as the
# Microsoft C runtime.
. (Join-Path $scriptDir 'package-common.ps1')
$quoting = [ordered]@{
    'endpoint'                                       = 'endpoint'
    ''                                               = '""'
    'C:\Program Files\Beacon\bin\beacon-otelcol.exe' = '"C:\Program Files\Beacon\bin\beacon-otelcol.exe"'
    'C:\dir with space\'                             = '"C:\dir with space\\"'
    'say "hi"'                                       = '"say \"hi\""'
    'C:\a\"b'                                        = '"C:\a\\\"b"'
    'C:\no\spaces\here'                              = 'C:\no\spaces\here'
}
foreach ($entry in $quoting.GetEnumerator()) {
    $got = ConvertTo-BeaconArgument $entry.Key
    if ($got -ne $entry.Value) {
        Fail "ConvertTo-BeaconArgument '$($entry.Key)' gave '$got', want '$($entry.Value)'"
    }
}

# A call that outlives its bound is stopped, reported as a timeout and recorded, and an ordinary
# call returns its own exit code. Windows-only programs stand in for beacon.exe.
if ($IsWindows -or $env:OS -eq 'Windows_NT') {
    $cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
    Open-BeaconPackageLog 'selftest'
    $code = Invoke-BeaconBounded -Beacon $cmd -Arguments @('/d', '/c', 'exit 7') -TimeoutSeconds 30
    if ($code -ne 7) { Fail "Invoke-BeaconBounded returned $code for a call that exited 7" }
    $started = Get-Date
    $code = Invoke-BeaconBounded -Beacon $cmd -Arguments @('/d', '/c', 'ping -n 60 127.0.0.1 >nul') -TimeoutSeconds 3
    $elapsed = ((Get-Date) - $started).TotalSeconds
    if ($code -ne $BeaconTimeoutExitCode) { Fail "Invoke-BeaconBounded returned $code for a call past its bound, not $BeaconTimeoutExitCode" }
    if ($elapsed -gt 30) { Fail "Invoke-BeaconBounded took ${elapsed}s to give up on a 3s bound" }
    if (Get-CimInstance Win32_Process -Filter "Name = 'PING.EXE'" | Where-Object { $_.CommandLine -match '-n 60 127\.0\.0\.1' }) {
        Fail "Invoke-BeaconBounded left the timed-out call's child process running"
    }
    $code = Invoke-BeaconBounded -Beacon (Join-Path $env:SystemRoot 'System32\no-such-beacon.exe') -Arguments @('version') -TimeoutSeconds 30
    if ($code -ne $BeaconLaunchFailedExitCode) { Fail "Invoke-BeaconBounded returned $code for a program that could not start, not $BeaconLaunchFailedExitCode" }
    $logPath = $BeaconPackageLogPath
    Close-BeaconPackageLog
    if (-not $logPath -or -not (Test-Path -LiteralPath $logPath)) {
        Fail "Open-BeaconPackageLog created no log"
    } else {
        $logText = Get-Content -Raw -LiteralPath $logPath
        if ($logText -notmatch 'TIMEOUT:') { Fail "the package log does not record the timeout" }
        if ($logText -notmatch 'exit 7:') { Fail "the package log does not record the exit code" }
        if ($logText -notmatch 'could not start') { Fail "the package log does not record a failed start" }
        if (([regex]::Matches($logText, 'TIMEOUT:')).Count -ne 1) { Fail "the package log records a timeout that did not happen" }
        Remove-Item -LiteralPath $logPath -Force
        Write-Output 'ok: Invoke-BeaconBounded returns exit codes, stops a call past its bound, reports a failed start, and logs all three'
    }
}

# BEACON_SESSION_SYNC from the environment or the policy key reaches `endpoint install`, and unset
# passes neither flag, so an upgrade keeps the endpoint's setting. The install script runs for real
# against a stub beacon.exe that records its arguments, with the policy key under HKCU and the
# system config in a temporary directory, so nothing needs elevation or touches the machine.
if ($IsWindows -or $env:OS -eq 'Windows_NT') {
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ('beacon-session-sync-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    $stub = Join-Path $work 'beacon.cmd'
    $argsFile = Join-Path $work 'args.txt'
    Set-Content -LiteralPath $stub -Value '@echo %*>>"%BEACON_TEST_ARGS%"' -Encoding Ascii
    $testPolicy = 'HKCU:\Software\BeaconPackagingTest-' + [Guid]::NewGuid().ToString('N')
    $shell = (Get-Process -Id $PID).Path
    $vars = @('BEACON_BIN', 'BEACON_POLICY_KEY', 'BEACON_SYSTEM_CONFIG', 'BEACON_SYSTEM_LOG', 'BEACON_TEST_ARGS', 'BEACON_SESSION_SYNC', 'BEACON_SERVICE')
    $saved = @{}
    foreach ($name in $vars) { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }
    try {
        $env:BEACON_BIN = $stub
        $env:BEACON_POLICY_KEY = $testPolicy
        $env:BEACON_SYSTEM_CONFIG = Join-Path $work 'config.json'
        $env:BEACON_SYSTEM_LOG = Join-Path $work 'runtime.jsonl'
        $env:BEACON_TEST_ARGS = $argsFile
        $env:BEACON_SERVICE = 'none'
        $cases = @(
            @{ Name = 'environment 1'; Env = '1'; Policy = $null; Want = '--session-sync' },
            @{ Name = 'environment No'; Env = 'No'; Policy = $null; Want = '--no-session-sync' },
            @{ Name = 'policy true'; Env = $null; Policy = 'true'; Want = '--session-sync' },
            @{ Name = 'environment over policy'; Env = '0'; Policy = '1'; Want = '--no-session-sync' },
            @{ Name = 'unset'; Env = $null; Policy = $null; Want = '' }
        )
        foreach ($case in $cases) {
            Remove-Item -LiteralPath $argsFile -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $testPolicy) { Remove-Item -LiteralPath $testPolicy -Recurse -Force }
            if ($null -ne $case.Policy) {
                New-Item -Path $testPolicy -Force | Out-Null
                New-ItemProperty -LiteralPath $testPolicy -Name 'BEACON_SESSION_SYNC' -Value $case.Policy | Out-Null
            }
            [Environment]::SetEnvironmentVariable('BEACON_SESSION_SYNC', $case.Env)
            & $shell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $scriptDir 'install-endpoint.ps1') *> $null
            $installCall = @(Get-Content -LiteralPath $argsFile -ErrorAction SilentlyContinue) | Where-Object { $_ -match '^endpoint install ' } | Select-Object -First 1
            $got = @(-split $installCall | Where-Object { $_ -in @('--session-sync', '--no-session-sync') }) -join ' '
            if (-not $installCall) {
                Fail "BEACON_SESSION_SYNC $($case.Name): install-endpoint.ps1 did not run endpoint install"
            } elseif ($got -ne $case.Want) {
                Fail "BEACON_SESSION_SYNC $($case.Name): endpoint install got '$got', want '$($case.Want)'"
            }
        }
        Write-Output 'ok: BEACON_SESSION_SYNC from the environment or the policy key reaches endpoint install, and unset passes neither flag'
    } finally {
        foreach ($name in $vars) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
        if (Test-Path -LiteralPath $testPolicy) { Remove-Item -LiteralPath $testPolicy -Recurse -Force }
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# BEACON_SPLUNK_* and BEACON_FALCON_* from the environment or the policy key reach `endpoint
# install`, and unset passes none of their flags, so an upgrade keeps the destinations the endpoint
# already has. The install script runs for real against a stub beacon.exe that records its
# arguments, with the policy key under HKCU and the system config in a temporary directory, so
# nothing needs elevation or touches the machine.
if ($IsWindows -or $env:OS -eq 'Windows_NT') {
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ('beacon-hec-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    $stub = Join-Path $work 'beacon.cmd'
    $argsFile = Join-Path $work 'args.txt'
    Set-Content -LiteralPath $stub -Value '@echo %*>>"%BEACON_TEST_ARGS%"' -Encoding Ascii
    $testPolicy = 'HKCU:\Software\BeaconPackagingTest-' + [Guid]::NewGuid().ToString('N')
    $shell = (Get-Process -Id $PID).Path
    $hecVars = @('BEACON_SPLUNK_HEC_ENDPOINT', 'BEACON_SPLUNK_HEC_TOKEN', 'BEACON_SPLUNK_INDEX', 'BEACON_SPLUNK_SOURCE', 'BEACON_SPLUNK_SOURCETYPE', 'BEACON_SPLUNK_INSECURE_SKIP_VERIFY', 'BEACON_SPLUNK_CA_FILE', 'BEACON_FALCON_HEC_ENDPOINT', 'BEACON_FALCON_HEC_TOKEN', 'BEACON_FALCON_INDEX', 'BEACON_FALCON_SOURCE', 'BEACON_FALCON_SOURCETYPE', 'BEACON_FALCON_INSECURE_SKIP_VERIFY', 'BEACON_FALCON_CA_FILE')
    $vars = @('BEACON_BIN', 'BEACON_POLICY_KEY', 'BEACON_SYSTEM_CONFIG', 'BEACON_SYSTEM_LOG', 'BEACON_TEST_ARGS', 'BEACON_SERVICE') + $hecVars
    $saved = @{}
    foreach ($name in $vars) { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }
    try {
        $env:BEACON_BIN = $stub
        $env:BEACON_POLICY_KEY = $testPolicy
        $env:BEACON_SYSTEM_CONFIG = Join-Path $work 'config.json'
        $env:BEACON_SYSTEM_LOG = Join-Path $work 'runtime.jsonl'
        $env:BEACON_TEST_ARGS = $argsFile
        $env:BEACON_SERVICE = 'none'
        $hecPairs = @(
            @('--splunk-hec-endpoint', 'https://splunk.example:8088/services/collector'),
            @('--splunk-hec-token', 'splunk-token'),
            @('--splunk-index', 'splunk-index'),
            @('--splunk-source', 'splunk-source'),
            @('--splunk-sourcetype', 'splunk:sourcetype'),
            @('--splunk-ca-file', 'C:\splunk-ca.pem'),
            @('--falcon-hec-endpoint', 'https://falcon.example/services/collector'),
            @('--falcon-hec-token', 'falcon-token'),
            @('--falcon-index', 'falcon-repo'),
            @('--falcon-source', 'falcon-source'),
            @('--falcon-sourcetype', 'json'),
            @('--falcon-ca-file', 'C:\falcon-ca.pem')
        )
        $hecFlags = @('--splunk-hec-endpoint', '--splunk-hec-token', '--splunk-index', '--splunk-source', '--splunk-sourcetype', '--splunk-insecure-skip-verify', '--splunk-ca-file', '--falcon-hec-endpoint', '--falcon-hec-token', '--falcon-index', '--falcon-source', '--falcon-sourcetype', '--falcon-insecure-skip-verify', '--falcon-ca-file')
        function Invoke-HecInstall {
            Remove-Item -LiteralPath $argsFile -ErrorAction SilentlyContinue
            & $shell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $scriptDir 'install-endpoint.ps1') *> $null
            $call = @(Get-Content -LiteralPath $argsFile -ErrorAction SilentlyContinue) | Where-Object { $_ -match '^endpoint install ' } | Select-Object -First 1
            if (-not $call) { return $null }
            return @(-split $call)
        }
        function Clear-HecSettings {
            foreach ($name in $hecVars) { [Environment]::SetEnvironmentVariable($name, $null) }
            if (Test-Path -LiteralPath $testPolicy) { Remove-Item -LiteralPath $testPolicy -Recurse -Force }
        }
        # All fourteen from the environment: every flag reaches endpoint install.
        Clear-HecSettings
        [Environment]::SetEnvironmentVariable('BEACON_SPLUNK_HEC_ENDPOINT', 'https://splunk.example:8088/services/collector')
        [Environment]::SetEnvironmentVariable('BEACON_SPLUNK_HEC_TOKEN', 'splunk-token')
        [Environment]::SetEnvironmentVariable('BEACON_SPLUNK_INDEX', 'splunk-index')
        [Environment]::SetEnvironmentVariable('BEACON_SPLUNK_SOURCE', 'splunk-source')
        [Environment]::SetEnvironmentVariable('BEACON_SPLUNK_SOURCETYPE', 'splunk:sourcetype')
        [Environment]::SetEnvironmentVariable('BEACON_SPLUNK_INSECURE_SKIP_VERIFY', '1')
        [Environment]::SetEnvironmentVariable('BEACON_SPLUNK_CA_FILE', 'C:\splunk-ca.pem')
        [Environment]::SetEnvironmentVariable('BEACON_FALCON_HEC_ENDPOINT', 'https://falcon.example/services/collector')
        [Environment]::SetEnvironmentVariable('BEACON_FALCON_HEC_TOKEN', 'falcon-token')
        [Environment]::SetEnvironmentVariable('BEACON_FALCON_INDEX', 'falcon-repo')
        [Environment]::SetEnvironmentVariable('BEACON_FALCON_SOURCE', 'falcon-source')
        [Environment]::SetEnvironmentVariable('BEACON_FALCON_SOURCETYPE', 'json')
        [Environment]::SetEnvironmentVariable('BEACON_FALCON_INSECURE_SKIP_VERIFY', 'yes')
        [Environment]::SetEnvironmentVariable('BEACON_FALCON_CA_FILE', 'C:\falcon-ca.pem')
        $tokens = Invoke-HecInstall
        if ($null -eq $tokens) {
            Fail "HEC settings (environment): install-endpoint.ps1 did not run endpoint install"
        } else {
            foreach ($pair in $hecPairs) {
                $at = [Array]::IndexOf($tokens, $pair[0])
                if ($at -lt 0 -or $at + 1 -ge $tokens.Count -or $tokens[$at + 1] -ne $pair[1]) {
                    Fail "HEC settings (environment): endpoint install got no '$($pair[0]) $($pair[1])'"
                }
            }
            foreach ($flag in @('--splunk-insecure-skip-verify', '--falcon-insecure-skip-verify')) {
                if ($tokens -notcontains $flag) { Fail "HEC settings (environment): endpoint install got no $flag" }
            }
        }
        # Skip verify off passes neither flag.
        Clear-HecSettings
        [Environment]::SetEnvironmentVariable('BEACON_SPLUNK_INSECURE_SKIP_VERIFY', '0')
        [Environment]::SetEnvironmentVariable('BEACON_FALCON_INSECURE_SKIP_VERIFY', 'false')
        $tokens = Invoke-HecInstall
        if ($null -eq $tokens) {
            Fail "HEC settings (skip verify off): install-endpoint.ps1 did not run endpoint install"
        } else {
            foreach ($flag in @('--splunk-insecure-skip-verify', '--falcon-insecure-skip-verify')) {
                if ($tokens -contains $flag) { Fail "HEC settings (skip verify off): endpoint install passed $flag" }
            }
        }
        # Policy values reach endpoint install.
        Clear-HecSettings
        New-Item -Path $testPolicy -Force | Out-Null
        New-ItemProperty -LiteralPath $testPolicy -Name 'BEACON_SPLUNK_HEC_TOKEN' -Value 'policy-splunk-token' | Out-Null
        New-ItemProperty -LiteralPath $testPolicy -Name 'BEACON_FALCON_HEC_ENDPOINT' -Value 'https://policy-falcon.example/services/collector' | Out-Null
        New-ItemProperty -LiteralPath $testPolicy -Name 'BEACON_FALCON_INSECURE_SKIP_VERIFY' -Value 'true' | Out-Null
        $tokens = Invoke-HecInstall
        if ($null -eq $tokens) {
            Fail "HEC settings (policy): install-endpoint.ps1 did not run endpoint install"
        } else {
            $at = [Array]::IndexOf($tokens, '--splunk-hec-token')
            if ($at -lt 0 -or $at + 1 -ge $tokens.Count -or $tokens[$at + 1] -ne 'policy-splunk-token') {
                Fail "HEC settings (policy): endpoint install got no '--splunk-hec-token policy-splunk-token'"
            }
            $at = [Array]::IndexOf($tokens, '--falcon-hec-endpoint')
            if ($at -lt 0 -or $at + 1 -ge $tokens.Count -or $tokens[$at + 1] -ne 'https://policy-falcon.example/services/collector') {
                Fail "HEC settings (policy): endpoint install got no '--falcon-hec-endpoint https://policy-falcon.example/services/collector'"
            }
            if ($tokens -notcontains '--falcon-insecure-skip-verify') { Fail "HEC settings (policy): endpoint install got no --falcon-insecure-skip-verify" }
        }
        # Unset passes none of the flags, so an upgrade keeps the destinations.
        Clear-HecSettings
        $tokens = Invoke-HecInstall
        if ($null -eq $tokens) {
            Fail "HEC settings (unset): install-endpoint.ps1 did not run endpoint install"
        } else {
            foreach ($flag in $hecFlags) {
                if ($tokens -contains $flag) { Fail "HEC settings (unset): endpoint install passed $flag" }
            }
        }
        Write-Output 'ok: BEACON_SPLUNK_* and BEACON_FALCON_* from the environment or the policy key reach endpoint install, and unset passes none of their flags'
    } finally {
        foreach ($name in $vars) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
        if (Test-Path -LiteralPath $testPolicy) { Remove-Item -LiteralPath $testPolicy -Recurse -Force }
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# The ACL on %ProgramData%\Beacon belongs to `beacon endpoint install --system`, which gives ordinary
# users read and execute plus append to the runtime log, and nothing that lets them delete, rename or
# plant links. A packaging script that grants Modify or Full Control on top would quietly undo that.
foreach ($name in @('install-endpoint.ps1', 'uninstall-endpoint.ps1')) {
    $text = Get-Content -Raw -LiteralPath (Join-Path $scriptDir $name)
    $code = ($text -split "`n" | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
    if ($code -match '(?i)icacls[^\n]*/grant' -or $code -match '(?i)FileSystemAccessRule') {
        Fail "$name grants file system access itself; the ACL is applied by 'beacon endpoint install --system' and must not be widened here"
    }
}

# The WiX source has to keep running the scripts rather than growing its own copy of the flags.
$wxs = Get-Content -Raw -LiteralPath (Join-Path $scriptDir 'beacon.wxs')
foreach ($needle in @('install-endpoint.ps1', 'uninstall-endpoint.ps1')) {
    if ($wxs -notmatch [regex]::Escape($needle)) {
        Fail "beacon.wxs no longer invokes $needle"
    }
}
# Both scripts dot-source package-common.ps1 from their own directory, so the package has to ship it.
$build = Get-Content -Raw -LiteralPath (Join-Path $scriptDir 'build-msi.ps1')
if ($wxs -notmatch [regex]::Escape('scripts\package-common.ps1') -or $build -notmatch [regex]::Escape('package-common.ps1')) {
    Fail "the MSI no longer ships package-common.ps1 beside the scripts that dot-source it"
}
# Vector ships in the MSI as it does in the .pkg and the Linux packages, and only from the pinned build.
if ($wxs -notmatch [regex]::Escape('bin\vector.exe') -or $build -notmatch [regex]::Escape("'bin\vector.exe'")) {
    Fail "the MSI no longer ships bin\vector.exe"
}
$fetch = Get-Content -Raw -LiteralPath (Join-Path $scriptDir 'fetch-vector.ps1')
if ($fetch -notmatch [regex]::Escape('packaging\vector\vector-$Version-SHA256SUMS') -or $fetch -match '(?i)timber\.io[^\n]*SHA256SUMS') {
    Fail "fetch-vector.ps1 must check the archive against the checksums committed in packaging\vector, not a downloaded file"
}
if ($wxs -match 'ExeCommand="[^"]*beacon\.exe') {
    Fail "beacon.wxs invokes beacon.exe directly; the install contract belongs in one place, not two"
}

if ($failures -gt 0) {
    Write-Output "$failures check(s) failed"
    exit 1
}
Write-Output 'Windows packaging scripts passed.'
