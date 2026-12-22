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

$scripts = @('install-endpoint.ps1', 'uninstall-endpoint.ps1', 'package-common.ps1', 'build-msi.ps1', 'fetch-vector.ps1', 'smoke-restricted-log.ps1', 'smoke-sentinel-forwarder.ps1', 'smoke-netd.ps1')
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
# Splunk and Falcon settings use the same names and flags as macOS. Each one must be read through
# Get-BeaconSetting so the environment wins over the administrator-controlled policy key.
$forwardingSettings = @(
    [pscustomobject]@{ Setting = 'BEACON_SPLUNK_HEC_ENDPOINT'; Flag = '--splunk-hec-endpoint'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_SPLUNK_HEC_TOKEN'; Flag = '--splunk-hec-token'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_SPLUNK_INDEX'; Flag = '--splunk-index'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_SPLUNK_SOURCE'; Flag = '--splunk-source'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_SPLUNK_SOURCETYPE'; Flag = '--splunk-sourcetype'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_SPLUNK_INSECURE_SKIP_VERIFY'; Flag = '--splunk-insecure-skip-verify'; Default = '0' }
    [pscustomobject]@{ Setting = 'BEACON_SPLUNK_CA_FILE'; Flag = '--splunk-ca-file'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_FALCON_HEC_ENDPOINT'; Flag = '--falcon-hec-endpoint'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_FALCON_HEC_TOKEN'; Flag = '--falcon-hec-token'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_FALCON_INDEX'; Flag = '--falcon-index'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_FALCON_SOURCE'; Flag = '--falcon-source'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_FALCON_SOURCETYPE'; Flag = '--falcon-sourcetype'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_FALCON_INSECURE_SKIP_VERIFY'; Flag = '--falcon-insecure-skip-verify'; Default = '0' }
    [pscustomobject]@{ Setting = 'BEACON_FALCON_CA_FILE'; Flag = '--falcon-ca-file'; Default = '' }
)
foreach ($contract in $forwardingSettings) {
    $read = "Get-BeaconSetting '$($contract.Setting)' '$($contract.Default)'"
    if ($install -notmatch [regex]::Escape($read)) {
        Fail "install-endpoint.ps1 no longer reads $($contract.Setting) through Get-BeaconSetting"
    }
    if ($install -notmatch [regex]::Escape("'$($contract.Flag)'")) {
        Fail "install-endpoint.ps1 no longer passes $($contract.Setting) on as $($contract.Flag)"
    }
}
foreach ($name in @('splunkInsecureSkipVerify', 'falconInsecureSkipVerify')) {
    if ($install -notmatch [regex]::Escape("`$$name -in @('1', 'true', 'yes')")) {
        Fail "install-endpoint.ps1 no longer accepts 1, true and yes for $name"
    }
}
# BEACON_NO_START accepts 1, true and yes, like the macOS and Linux scripts: a
# configuration manager that writes true or yes must not silently lose the setting.
if ($install -notmatch [regex]::Escape("-in @('1', 'true', 'yes')")) {
    Fail "install-endpoint.ps1 no longer accepts true/yes for BEACON_NO_START"
}
if ($install -notmatch [regex]::Escape('HKLM:\SOFTWARE\Policies\Beacon\Endpoint')) {
    Fail "install-endpoint.ps1 no longer reads install settings from the HKLM:\SOFTWARE\Policies\Beacon\Endpoint policy key"
}
if ($install -notmatch [regex]::Escape('[StringComparison]::OrdinalIgnoreCase') -or
    $install -notmatch [regex]::Escape('BEACON_POLICY_TEST_TRUSTED_SIDS')) {
    Fail 'install-endpoint.ps1 must ignore the packaging trusted-SID hook for the real policy key without regard to path case'
}
if ($install -notmatch [regex]::Escape('GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])') -or
    $install -notmatch [regex]::Escape('the ACL could not be checked:')) {
    Fail 'install-endpoint.ps1 must read ACL identities as SIDs and log a fail-closed ACL-check exception'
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
# BEACON_CODEX_HOOKS says where the Codex hooks go, the same contract on all three platforms.
if ($install -notmatch "BEACON_CODEX_HOOKS" -or $install -notmatch [regex]::Escape("'--codex-hooks'")) {
    Fail "install-endpoint.ps1 no longer passes BEACON_CODEX_HOOKS on as --codex-hooks"
}
# BEACON_RUNTIME_TELEMETRY_CONTENT says whether Beacon's runtime telemetry settings export prompts.
if ($install -notmatch "Get-BeaconSetting 'BEACON_RUNTIME_TELEMETRY_CONTENT'" -or $install -notmatch [regex]::Escape("'--runtime-telemetry-content'")) {
    Fail "install-endpoint.ps1 no longer passes BEACON_RUNTIME_TELEMETRY_CONTENT on as --runtime-telemetry-content"
}
if ($install -notmatch "BEACON_CLAUDE_METRICS_TEMPORALITY" -or $install -notmatch [regex]::Escape("'--claude-metrics-temporality'")) {
    Fail "install-endpoint.ps1 no longer passes BEACON_CLAUDE_METRICS_TEMPORALITY on as --claude-metrics-temporality"
}
# The OTLP forward settings have the same names and flags as on Linux and macOS, read through
# Get-BeaconSetting so the environment wins over the policy key; the headers are a list read through
# Get-BeaconMultiSetting, which holds policy values to the same ACL check as the HEC tokens.
foreach ($contract in @(
    [pscustomobject]@{ Setting = 'BEACON_OTLP_FORWARD'; Flag = '--no-otlp-forward'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_OTLP_FORWARD_ENDPOINT'; Flag = '--otlp-forward-endpoint'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_OTLP_FORWARD_PROTOCOL'; Flag = '--otlp-forward-protocol'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_OTLP_FORWARD_CONTENT'; Flag = '--otlp-forward-content'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_OTLP_FORWARD_HARNESSES'; Flag = '--otlp-forward-harness'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_OTLP_FORWARD_HEADERS_FILE'; Flag = '--otlp-forward-headers-file'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_OTLP_FORWARD_INSECURE'; Flag = '--otlp-forward-insecure'; Default = '0' }
    [pscustomobject]@{ Setting = 'BEACON_OTLP_FORWARD_INSECURE_SKIP_VERIFY'; Flag = '--otlp-forward-insecure-skip-verify'; Default = '0' }
    [pscustomobject]@{ Setting = 'BEACON_OTLP_FORWARD_CA_FILE'; Flag = '--otlp-forward-ca-file'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_VECTOR_CONFIG'; Flag = '--vector-config'; Default = '' }
    [pscustomobject]@{ Setting = 'BEACON_VECTOR_FORWARDER'; Flag = '--no-vector-forwarder'; Default = '' }
)) {
    if ($install -notmatch [regex]::Escape("Get-BeaconSetting '$($contract.Setting)' '$($contract.Default)'")) {
        Fail "install-endpoint.ps1 no longer reads $($contract.Setting) through Get-BeaconSetting"
    }
    if ($install -notmatch [regex]::Escape("'$($contract.Flag)'")) {
        Fail "install-endpoint.ps1 no longer passes $($contract.Setting) on as $($contract.Flag)"
    }
}
if ($install -notmatch [regex]::Escape("Get-BeaconMultiSetting 'BEACON_OTLP_FORWARD_HEADERS'") -or
    $install -notmatch [regex]::Escape("'--otlp-forward-header'")) {
    Fail "install-endpoint.ps1 no longer passes BEACON_OTLP_FORWARD_HEADERS on as --otlp-forward-header"
}
# BEACON_DASHBOARD is the administrator's dashboard switch, the same contract on all three platforms.
if ($install -notmatch "BEACON_DASHBOARD" -or $install -notmatch [regex]::Escape("'--dashboard'")) {
    Fail "install-endpoint.ps1 no longer passes BEACON_DASHBOARD on as --dashboard"
}
# An unattended first install (below the installer's full interface) defaults the dashboard to
# disabled, whatever the service mode, as on Linux and macOS.
if ($install -notmatch [regex]::Escape("[string]::IsNullOrWhiteSpace(`$dashboard) -and `$firstInstall -and `$uiLevelValue -lt 4) { `$dashboard = 'disabled' }")) {
    Fail "install-endpoint.ps1 must default an unattended first install's dashboard to disabled"
}
# BEACON_ENDPOINT_HARNESSES is recorded as --user-hooks for the per-user step only when it is set:
# unset, an upgrade keeps the endpoint's recorded user_hooks setting (auto when none). off sets up
# nobody and leaves the install's own to detection.
if ($install -notmatch [regex]::Escape("Get-BeaconSetting 'BEACON_ENDPOINT_HARNESSES' ''") -or
    $install -notmatch [regex]::Escape("if (-not [string]::IsNullOrWhiteSpace(`$harnesses)) { `$installArgs += @('--user-hooks', `$harnesses) }") -or
    $install -notmatch [regex]::Escape("if (-not [string]::IsNullOrWhiteSpace(`$harnesses)) { `$userConfigArgs += @('--harness', `$harnesses) }") -or
    $install -notmatch [regex]::Escape("-ieq 'off') { `$rootHarnesses = 'auto' }")) {
    Fail "install-endpoint.ps1 must pass BEACON_ENDPOINT_HARNESSES on as --user-hooks and --harness only when it is set"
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
# The self-updater's rollback removes the failed package before reinstalling the previous one, and
# says so with BEACON_ROLLBACK; that removal must keep what an upgrade keeps (beacon-netd stays on).
if ($wxs -notmatch [regex]::Escape('-Rollback &quot;[BEACON_ROLLBACK]&quot;')) {
    Fail "beacon.wxs no longer passes [BEACON_ROLLBACK] to uninstall-endpoint.ps1"
}
if ($wxs -notmatch [regex]::Escape('<Property Id="BEACON_ROLLBACK" Secure="yes" />')) {
    Fail "beacon.wxs no longer declares BEACON_ROLLBACK as a secure property"
}
if ($uninstall -notmatch [regex]::Escape("(`$Rollback -eq '1')")) {
    Fail "uninstall-endpoint.ps1 no longer treats a rollback's removal as the first half of an upgrade"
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

# The package runner logs command lines on start, failure, timeout and exit. Token values are
# redacted in the shared display string without changing the argument array sent to beacon.exe.
$redactionSecret = 'windows-package-token-secret'
$equalsRedactionSecret = 'windows-package-equals-token-secret'
$redacted = Format-BeaconArgumentsForLog @(
    'endpoint', 'install', '--splunk-hec-token', $redactionSecret,
    '--falcon-hec-token', $redactionSecret,
    "--splunk-hec-token=$equalsRedactionSecret",
    "--falcon-hec-token=$equalsRedactionSecret",
    '--falcon-source', 'beacon'
)
if ($redacted -match [regex]::Escape($redactionSecret) -or $redacted -match [regex]::Escape($equalsRedactionSecret)) {
    Fail 'Format-BeaconArgumentsForLog included a Splunk or Falcon token'
}
if (([regex]::Matches($redacted, [regex]::Escape('[REDACTED]'))).Count -ne 4) {
    Fail "Format-BeaconArgumentsForLog did not redact split and equals-form token values: $redacted"
}
if ($redacted -notmatch [regex]::Escape('--falcon-source beacon')) {
    Fail "Format-BeaconArgumentsForLog removed a non-secret forwarding argument: $redacted"
}
# An OTLP forward header keeps its name in the log, so the log says which headers were set, and loses
# its value, in both the split and the equals form.
$headerSecret = 'service.name,host.name'
$redactedHeaders = Format-BeaconArgumentsForLog @(
    '--otlp-forward-endpoint', 'https://otel.example.com',
    '--otlp-forward-header', "VL-Stream-Fields=$headerSecret",
    "--otlp-forward-header=authorization=Bearer $redactionSecret"
)
if ($redactedHeaders -match [regex]::Escape($headerSecret) -or $redactedHeaders -match [regex]::Escape($redactionSecret)) {
    Fail "Format-BeaconArgumentsForLog included an OTLP forward header value: $redactedHeaders"
}
if ($redactedHeaders -notmatch [regex]::Escape('--otlp-forward-header VL-Stream-Fields=[REDACTED]') -or
    $redactedHeaders -notmatch [regex]::Escape('--otlp-forward-header=authorization=[REDACTED]') -or
    $redactedHeaders -notmatch [regex]::Escape('--otlp-forward-endpoint https://otel.example.com')) {
    Fail "Format-BeaconArgumentsForLog did not keep the header names and the endpoint: $redactedHeaders"
}
# A header with no = (written as "Authorization: Bearer <token>") has no name to keep, so it goes
# whole, in both forms.
$colonSecret = 'colon-header-secret'
$redactedColon = Format-BeaconArgumentsForLog @(
    '--otlp-forward-header', "Authorization: Bearer $colonSecret",
    "--otlp-forward-header=Authorization: Bearer $colonSecret"
)
if ($redactedColon -match [regex]::Escape($colonSecret) -or $redactedColon -match 'Authorization') {
    Fail "Format-BeaconArgumentsForLog included a header that has no =: $redactedColon"
}
if ($redactedColon -ne '--otlp-forward-header [REDACTED] --otlp-forward-header=[REDACTED]') {
    Fail "Format-BeaconArgumentsForLog did not redact a header with no = whole: $redactedColon"
}
$protected = Protect-BeaconLogText "before $redactionSecret after" @($redactionSecret)
if ($protected -match [regex]::Escape($redactionSecret) -or $protected -ne 'before [REDACTED] after') {
    Fail "Protect-BeaconLogText did not redact a token from process output: $protected"
}

# A call that outlives its bound is stopped, reported as a timeout and recorded, and an ordinary
# call returns its own exit code. Windows-only programs stand in for beacon.exe.
if ($IsWindows -or $env:OS -eq 'Windows_NT') {
    $cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
    Open-BeaconPackageLog 'selftest'
    $code = Invoke-BeaconBounded -Beacon $cmd -Arguments @('/d', '/c', 'exit 7') -TimeoutSeconds 30
    if ($code -ne 7) { Fail "Invoke-BeaconBounded returned $code for a call that exited 7" }
    $code = Invoke-BeaconBounded -Beacon $cmd -Arguments @(
        '/d', '/c', 'echo',
        '--splunk-hec-token', $redactionSecret,
        '--falcon-hec-token', $redactionSecret,
        "--splunk-hec-token=$equalsRedactionSecret",
        "--falcon-hec-token=$equalsRedactionSecret"
    ) -TimeoutSeconds 30
    if ($code -ne 0) { Fail "Invoke-BeaconBounded returned $code for the token redaction log check" }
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
        if ($logText -match [regex]::Escape($redactionSecret)) { Fail "the package log contains a Splunk or Falcon token" }
        if ($logText -match [regex]::Escape($equalsRedactionSecret)) { Fail "the package log contains an equals-form Splunk or Falcon token" }
        if (([regex]::Matches($logText, [regex]::Escape('[REDACTED]'))).Count -lt 2) { Fail "the package log did not redact both token values" }
        $redactedOutput = 'stdout> --splunk-hec-token [REDACTED] --falcon-hec-token [REDACTED] --splunk-hec-token=[REDACTED] --falcon-hec-token=[REDACTED]'
        if ($logText -notmatch [regex]::Escape($redactedOutput)) { Fail "the package log did not redact echoed split and equals-form tokens" }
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

# HEC tokens from the policy key are accepted only when its owner and every ACE that can read or
# re-permission it belong to SYSTEM, Administrators, or the packaging test's explicitly trusted SID.
# The environment wins regardless of the policy ACL. Protected HKCU test keys exercise every path
# without elevation; the test-only SID hook lets them trust the hosted runner's account.
if ($IsWindows -or $env:OS -eq 'Windows_NT') {
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ('beacon-policy-token-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    $stub = Join-Path $work 'beacon.cmd'
    $argsFile = Join-Path $work 'args.txt'
    Set-Content -LiteralPath $stub -Value '@echo %*>>"%BEACON_TEST_ARGS%"' -Encoding Ascii
    $testPolicy = 'HKCU:\Software\BeaconPackagingTokenTest-' + [Guid]::NewGuid().ToString('N')
    $shell = (Get-Process -Id $PID).Path
    $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $vars = @(
        'BEACON_BIN', 'BEACON_POLICY_KEY', 'BEACON_POLICY_TEST_TRUSTED_SIDS',
        'BEACON_SYSTEM_CONFIG', 'BEACON_SYSTEM_LOG', 'BEACON_TEST_ARGS', 'BEACON_SERVICE',
        'BEACON_SPLUNK_HEC_ENDPOINT', 'BEACON_SPLUNK_HEC_TOKEN',
        'BEACON_FALCON_HEC_ENDPOINT', 'BEACON_FALCON_HEC_TOKEN', 'TEMP', 'TMP'
    )
    $saved = @{}
    foreach ($name in $vars) { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }
    try {
        $env:BEACON_BIN = $stub
        $env:BEACON_POLICY_KEY = $testPolicy
        $env:BEACON_SYSTEM_CONFIG = Join-Path $work 'config.json'
        $env:BEACON_SYSTEM_LOG = Join-Path $work 'runtime.jsonl'
        $env:BEACON_TEST_ARGS = $argsFile
        $env:BEACON_SERVICE = 'none'
        $env:TEMP = $work
        $env:TMP = $work

        $cases = @(
            @{ Name = 'untrusted owner'; Trusted = $false; Environment = $false; EndpointEnvironment = $false; EmptyToken = $false; UntrustedRights = $null; WantSplunk = ''; WantFalcon = ''; Warn = $true; Skip = $true },
            @{ Name = 'untrusted owner with environment endpoint'; Trusted = $false; Environment = $false; EndpointEnvironment = $true; EmptyToken = $false; UntrustedRights = $null; WantSplunk = ''; WantFalcon = ''; Warn = $true; Skip = $true },
            @{ Name = 'untrusted query value ACE'; Trusted = $true; Environment = $false; EndpointEnvironment = $false; EmptyToken = $false; UntrustedRights = [System.Security.AccessControl.RegistryRights]::QueryValues; WantSplunk = ''; WantFalcon = ''; Warn = $true; Skip = $true },
            @{ Name = 'untrusted generic read ACE'; Trusted = $true; Environment = $false; EndpointEnvironment = $false; EmptyToken = $false; UntrustedRights = ([Enum]::ToObject([System.Security.AccessControl.RegistryRights], [int32]::MinValue)); WantSplunk = ''; WantFalcon = ''; Warn = $true; Skip = $true },
            @{ Name = 'untrusted change permissions ACE'; Trusted = $true; Environment = $false; EndpointEnvironment = $false; EmptyToken = $false; UntrustedRights = [System.Security.AccessControl.RegistryRights]::ChangePermissions; WantSplunk = ''; WantFalcon = ''; Warn = $true; Skip = $true },
            @{ Name = 'untrusted take ownership ACE'; Trusted = $true; Environment = $false; EndpointEnvironment = $false; EmptyToken = $false; UntrustedRights = [System.Security.AccessControl.RegistryRights]::TakeOwnership; WantSplunk = ''; WantFalcon = ''; Warn = $true; Skip = $true },
            @{ Name = 'untrusted generic all ACE'; Trusted = $true; Environment = $false; EndpointEnvironment = $false; EmptyToken = $false; UntrustedRights = ([Enum]::ToObject([System.Security.AccessControl.RegistryRights], 268435456)); WantSplunk = ''; WantFalcon = ''; Warn = $true; Skip = $true },
            @{ Name = 'untrusted enumerate-only ACE'; Trusted = $true; Environment = $false; EndpointEnvironment = $false; EmptyToken = $false; UntrustedRights = [System.Security.AccessControl.RegistryRights]::EnumerateSubKeys; WantSplunk = 'policy-splunk-token'; WantFalcon = 'policy-falcon-token'; Warn = $false; Skip = $false },
            @{ Name = 'empty policy token'; Trusted = $false; Environment = $false; EndpointEnvironment = $false; EmptyToken = $true; UntrustedRights = $null; WantSplunk = ''; WantFalcon = ''; Warn = $false; Skip = $false },
            @{ Name = 'unprotected environment token'; Trusted = $false; Environment = $true; EndpointEnvironment = $false; EmptyToken = $false; UntrustedRights = $null; WantSplunk = 'env-splunk-token'; WantFalcon = 'env-falcon-token'; Warn = $false; Skip = $false },
            @{ Name = 'protected policy'; Trusted = $true; Environment = $false; EndpointEnvironment = $false; EmptyToken = $false; UntrustedRights = $null; WantSplunk = 'policy-splunk-token'; WantFalcon = 'policy-falcon-token'; Warn = $false; Skip = $false },
            @{ Name = 'protected environment'; Trusted = $true; Environment = $true; EndpointEnvironment = $false; EmptyToken = $false; UntrustedRights = $null; WantSplunk = 'env-splunk-token'; WantFalcon = 'env-falcon-token'; Warn = $false; Skip = $false }
        )
        foreach ($case in $cases) {
            Remove-Item -LiteralPath $argsFile -ErrorAction SilentlyContinue
            Get-ChildItem -LiteralPath $work -Filter 'beacon-package-install-*.log' -ErrorAction SilentlyContinue |
                Remove-Item -Force
            if (Test-Path -LiteralPath $testPolicy) { Remove-Item -LiteralPath $testPolicy -Recurse -Force }
            New-Item -Path $testPolicy -Force | Out-Null
            $policySplunkToken = if ($case.EmptyToken) { '' } else { 'policy-splunk-token' }
            $policyFalconToken = if ($case.EmptyToken) { '' } else { 'policy-falcon-token' }
            New-ItemProperty -LiteralPath $testPolicy -Name 'BEACON_SPLUNK_HEC_TOKEN' -Value $policySplunkToken | Out-Null
            New-ItemProperty -LiteralPath $testPolicy -Name 'BEACON_FALCON_HEC_TOKEN' -Value $policyFalconToken | Out-Null
            foreach ($property in @(
                @{ Name = 'BEACON_SPLUNK_HEC_ENDPOINT'; Value = 'https://policy-splunk.invalid' },
                @{ Name = 'BEACON_SPLUNK_INDEX'; Value = 'policy-index' },
                @{ Name = 'BEACON_SPLUNK_SOURCE'; Value = 'policy-source' },
                @{ Name = 'BEACON_SPLUNK_SOURCETYPE'; Value = 'policy-sourcetype' },
                @{ Name = 'BEACON_SPLUNK_INSECURE_SKIP_VERIFY'; Value = 'true' },
                @{ Name = 'BEACON_SPLUNK_CA_FILE'; Value = 'policy-splunk-ca.pem' },
                @{ Name = 'BEACON_FALCON_HEC_ENDPOINT'; Value = 'https://policy-falcon.invalid' },
                @{ Name = 'BEACON_FALCON_INDEX'; Value = 'policy-repository' },
                @{ Name = 'BEACON_FALCON_SOURCE'; Value = 'policy-source' },
                @{ Name = 'BEACON_FALCON_SOURCETYPE'; Value = 'policy-parser' },
                @{ Name = 'BEACON_FALCON_INSECURE_SKIP_VERIFY'; Value = 'true' },
                @{ Name = 'BEACON_FALCON_CA_FILE'; Value = 'policy-falcon-ca.pem' }
            )) {
                New-ItemProperty -LiteralPath $testPolicy -Name $property.Name -Value $property.Value | Out-Null
            }

            $acl = Get-Acl -Path $testPolicy
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRuleSpecific($rule) }
            $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier($currentSid)))
            foreach ($sid in @('S-1-5-18', 'S-1-5-32-544', $currentSid)) {
                $identity = New-Object System.Security.Principal.SecurityIdentifier($sid)
                $rule = New-Object System.Security.AccessControl.RegistryAccessRule(
                    $identity,
                    [System.Security.AccessControl.RegistryRights]::FullControl,
                    [System.Security.AccessControl.AccessControlType]::Allow
                )
                [void]$acl.AddAccessRule($rule)
            }
            if ($null -ne $case.UntrustedRights) {
                $users = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
                $untrustedRule = New-Object System.Security.AccessControl.RegistryAccessRule(
                    $users,
                    $case.UntrustedRights,
                    [System.Security.AccessControl.AccessControlType]::Allow
                )
                [void]$acl.AddAccessRule($untrustedRule)
            }
            Set-Acl -Path $testPolicy -AclObject $acl

            if ($case.Trusted) {
                $env:BEACON_POLICY_TEST_TRUSTED_SIDS = $currentSid
            } else {
                Remove-Item Env:BEACON_POLICY_TEST_TRUSTED_SIDS -ErrorAction SilentlyContinue
            }
            if ($case.Environment) {
                $env:BEACON_SPLUNK_HEC_TOKEN = 'env-splunk-token'
                $env:BEACON_FALCON_HEC_TOKEN = 'env-falcon-token'
            } else {
                Remove-Item Env:BEACON_SPLUNK_HEC_TOKEN -ErrorAction SilentlyContinue
                Remove-Item Env:BEACON_FALCON_HEC_TOKEN -ErrorAction SilentlyContinue
            }
            if ($case.EndpointEnvironment) {
                $env:BEACON_SPLUNK_HEC_ENDPOINT = 'https://environment-splunk.invalid'
                $env:BEACON_FALCON_HEC_ENDPOINT = 'https://environment-falcon.invalid'
            } else {
                Remove-Item Env:BEACON_SPLUNK_HEC_ENDPOINT -ErrorAction SilentlyContinue
                Remove-Item Env:BEACON_FALCON_HEC_ENDPOINT -ErrorAction SilentlyContinue
            }

            & $shell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $scriptDir 'install-endpoint.ps1') *> $null
            $installCall = @(Get-Content -LiteralPath $argsFile -ErrorAction SilentlyContinue) |
                Where-Object { $_ -match '^endpoint install ' } | Select-Object -First 1
            if (-not $installCall) {
                Fail "policy token $($case.Name): install-endpoint.ps1 did not run endpoint install"
                continue
            }
            foreach ($token in @('policy-splunk-token', 'policy-falcon-token', 'env-splunk-token', 'env-falcon-token')) {
                $wanted = $token -eq $case.WantSplunk -or $token -eq $case.WantFalcon
                if ($wanted -ne ($installCall -match [regex]::Escape($token))) {
                    Fail "policy token $($case.Name): endpoint install token selection was incorrect"
                }
            }
            if ($case.Skip -and ($installCall -match '(?:^| )--splunk-' -or $installCall -match '(?:^| )--falcon-')) {
                Fail "policy token $($case.Name): rejected provider forwarding flags reached endpoint install"
            }

            $log = Get-ChildItem -LiteralPath $work -Filter 'beacon-package-install-*.log' | Select-Object -First 1
            if (-not $log) {
                Fail "policy token $($case.Name): install created no package log"
                continue
            }
            $logText = Get-Content -Raw -LiteralPath $log.FullName
            foreach ($token in @('policy-splunk-token', 'policy-falcon-token', 'env-splunk-token', 'env-falcon-token')) {
                if ($logText -match [regex]::Escape($token)) {
                    Fail "policy token $($case.Name): package log contained a token value"
                }
            }
            foreach ($warningCase in @(
                @{ Provider = 'Splunk'; Setting = 'BEACON_SPLUNK_HEC_TOKEN' },
                @{ Provider = 'Falcon'; Setting = 'BEACON_FALCON_HEC_TOKEN' }
            )) {
                $warning = "skipped $($warningCase.Provider) forwarding settings because $($warningCase.Setting) from policy key $testPolicy was rejected"
                $warningCount = ([regex]::Matches($logText, [regex]::Escape($warning))).Count
                if ($case.Warn -and $warningCount -ne 1) {
                    Fail "policy token $($case.Name): expected one ACL warning for $($warningCase.Setting), got $warningCount"
                } elseif (-not $case.Warn -and $warningCount -ne 0) {
                    Fail "policy token $($case.Name): unexpected ACL warning for $($warningCase.Setting)"
                }
            }
        }
        Write-Output 'ok: policy HEC tokens require trusted ownership and ACLs, rejection skips each provider, environment tokens win, and warnings contain no token values'
    } finally {
        foreach ($name in $vars) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
        if (Test-Path -LiteralPath $testPolicy) { Remove-Item -LiteralPath $testPolicy -Recurse -Force }
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# The OTLP forward from the environment or the policy key reaches `endpoint install`: headers as a
# REG_MULTI_SZ policy value (one name=value per string, so a value may hold commas) taken only from a
# key that passes the token ACL check, a rejected key skipping the whole forward so the endpoint keeps
# its own; unset passes no forward flag; BEACON_OTLP_FORWARD=0 removes it. No header value reaches
# the package log.
if ($IsWindows -or $env:OS -eq 'Windows_NT') {
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ('beacon-otlp-forward-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    $stub = Join-Path $work 'beacon.cmd'
    $argsFile = Join-Path $work 'args.txt'
    Set-Content -LiteralPath $stub -Value '@echo %*>>"%BEACON_TEST_ARGS%"' -Encoding Ascii
    $testPolicy = 'HKCU:\Software\BeaconPackagingForwardTest-' + [Guid]::NewGuid().ToString('N')
    $shell = (Get-Process -Id $PID).Path
    $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $vars = @(
        'BEACON_BIN', 'BEACON_POLICY_KEY', 'BEACON_POLICY_TEST_TRUSTED_SIDS',
        'BEACON_SYSTEM_CONFIG', 'BEACON_SYSTEM_LOG', 'BEACON_TEST_ARGS', 'BEACON_SERVICE',
        'BEACON_OTLP_FORWARD', 'BEACON_OTLP_FORWARD_ENDPOINT', 'BEACON_OTLP_FORWARD_HEADERS',
        'BEACON_OTLP_FORWARD_HEADERS_FILE', 'TEMP', 'TMP'
    )
    $saved = @{}
    foreach ($name in $vars) { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }
    try {
        $env:BEACON_BIN = $stub
        $env:BEACON_POLICY_KEY = $testPolicy
        $env:BEACON_SYSTEM_CONFIG = Join-Path $work 'config.json'
        $env:BEACON_SYSTEM_LOG = Join-Path $work 'runtime.jsonl'
        $env:BEACON_TEST_ARGS = $argsFile
        $env:BEACON_SERVICE = 'none'
        $env:TEMP = $work
        $env:TMP = $work
        $headersSecret = 'service.name,host.name'
        # Headers files: one only SYSTEM, Administrators and this account can open, which is taken, and
        # one Users can read, which beacon.exe would refuse and so skips the forward.
        $privateHeaders = Join-Path $work 'private-headers'
        $openHeaders = Join-Path $work 'open-headers'
        # Private too: UTF-16, as Windows PowerShell 5.1's Out-File writes it, which beacon.exe decodes
        # and so is taken; and a colon in a name, which the config refuses.
        $utf16Headers = Join-Path $work 'utf16-headers'
        $colonHeaders = Join-Path $work 'colon-headers'
        foreach ($file in @($privateHeaders, $openHeaders, $utf16Headers, $colonHeaders)) {
            $headerLines = @('x-tenant=devtools', "VL-Stream-Fields=$headersSecret")
            if ($file -eq $colonHeaders) { $headerLines = @('x-tenant=devtools', 'x-api-key:s3cret==') }
            $encoding = 'Ascii'
            if ($file -eq $utf16Headers) { $encoding = 'Unicode' }
            Set-Content -LiteralPath $file -Value $headerLines -Encoding $encoding
            $fileAcl = Get-Acl -LiteralPath $file
            $fileAcl.SetAccessRuleProtection($true, $false)
            foreach ($rule in @($fileAcl.Access)) { [void]$fileAcl.RemoveAccessRuleSpecific($rule) }
            $grantees = @('S-1-5-18', 'S-1-5-32-544', $currentSid)
            if ($file -eq $openHeaders) { $grantees += 'S-1-5-32-545' }
            foreach ($sid in $grantees) {
                $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                    (New-Object System.Security.Principal.SecurityIdentifier($sid)),
                    [System.Security.AccessControl.FileSystemRights]::FullControl,
                    [System.Security.AccessControl.AccessControlType]::Allow)
                [void]$fileAcl.AddAccessRule($rule)
            }
            Set-Acl -LiteralPath $file -AclObject $fileAcl
        }
        $cases = @(
            @{ Name = 'unset'; Policy = $false; Trusted = $false; Env = @{}; Want = @(); Warn = $false },
            @{ Name = 'environment'; Policy = $false; Trusted = $false
               Env = @{ BEACON_OTLP_FORWARD_ENDPOINT = 'https://env.example.com'; BEACON_OTLP_FORWARD_HEADERS = "x-tenant=devtools`nVL-Stream-Fields=$headersSecret" }
               Want = @('--otlp-forward-endpoint', 'https://env.example.com', '--otlp-forward-protocol', 'http/protobuf', '--otlp-forward-header', 'x-tenant=devtools', '--otlp-forward-header', "VL-Stream-Fields=$headersSecret"); Warn = $false },
            @{ Name = 'trusted policy'; Policy = $true; Trusted = $true; Env = @{}
               Want = @('--otlp-forward-endpoint', 'https://policy.example.com', '--otlp-forward-protocol', 'http/protobuf', '--otlp-forward-header', 'x-tenant=devtools', '--otlp-forward-header', "VL-Stream-Fields=$headersSecret"); Warn = $false },
            @{ Name = 'untrusted policy'; Policy = $true; Trusted = $false; Env = @{}; Want = @(); Warn = $true },
            @{ Name = 'content'; Policy = $false; Trusted = $false
               Env = @{ BEACON_OTLP_FORWARD_ENDPOINT = 'https://env.example.com'; BEACON_OTLP_FORWARD_CONTENT = ' Metadata ' }
               Want = @('--otlp-forward-endpoint', 'https://env.example.com', '--otlp-forward-protocol', 'http/protobuf', '--otlp-forward-content', 'metadata'); Warn = $false },
            @{ Name = 'content without an endpoint'; Policy = $false; Trusted = $false
               Env = @{ BEACON_OTLP_FORWARD_CONTENT = 'metadata' }; Want = @(); Warn = $false },
            @{ Name = 'off'; Policy = $true; Trusted = $true; Env = @{ BEACON_OTLP_FORWARD = '0' }; Want = @('--no-otlp-forward'); Warn = $false },
            # A header written as "Authorization: Bearer <token>" has no =; beacon.exe would refuse it
            # and quote it into the log, so the forward is skipped and the line named by its number.
            @{ Name = 'header without ='; Policy = $false; Trusted = $false
               Env = @{ BEACON_OTLP_FORWARD_ENDPOINT = 'https://env.example.com'; BEACON_OTLP_FORWARD_HEADERS = "x-tenant=devtools`nAuthorization: Bearer s3cret-colon" }
               Want = @(); Warn = $false; LogHas = 'line 2 of BEACON_OTLP_FORWARD_HEADERS is not name=value' },
            @{ Name = 'private headers file'; Policy = $false; Trusted = $false
               Env = @{ BEACON_OTLP_FORWARD_ENDPOINT = 'https://env.example.com'; BEACON_OTLP_FORWARD_HEADERS_FILE = $privateHeaders }
               Want = @('--otlp-forward-endpoint', 'https://env.example.com', '--otlp-forward-protocol', 'http/protobuf', '--otlp-forward-headers-file', $privateHeaders); Warn = $false },
            @{ Name = 'header with a colon in its name'; Policy = $false; Trusted = $false
               Env = @{ BEACON_OTLP_FORWARD_ENDPOINT = 'https://env.example.com'; BEACON_OTLP_FORWARD_HEADERS = "x-tenant=devtools`nx-api-key:s3cret==" }
               Want = @(); Warn = $false; LogHas = 'line 2 of BEACON_OTLP_FORWARD_HEADERS is not name=value' },
            @{ Name = 'UTF-16 headers file'; Policy = $false; Trusted = $false
               Env = @{ BEACON_OTLP_FORWARD_ENDPOINT = 'https://env.example.com'; BEACON_OTLP_FORWARD_HEADERS_FILE = $utf16Headers }
               Want = @('--otlp-forward-endpoint', 'https://env.example.com', '--otlp-forward-protocol', 'http/protobuf', '--otlp-forward-headers-file', $utf16Headers); Warn = $false },
            @{ Name = 'headers file with a colon in a name'; Policy = $false; Trusted = $false
               Env = @{ BEACON_OTLP_FORWARD_ENDPOINT = 'https://env.example.com'; BEACON_OTLP_FORWARD_HEADERS_FILE = $colonHeaders }
               Want = @(); Warn = $false; LogHas = 'BEACON_OTLP_FORWARD_HEADERS_FILE names is not name=value at line 2' },
            @{ Name = 'headers file Users can read'; Policy = $false; Trusted = $false
               Env = @{ BEACON_OTLP_FORWARD_ENDPOINT = 'https://env.example.com'; BEACON_OTLP_FORWARD_HEADERS_FILE = $openHeaders }
               Want = @(); Warn = $false; LogHas = 'BEACON_OTLP_FORWARD_HEADERS_FILE names is open to other accounts' },
            @{ Name = 'missing headers file'; Policy = $false; Trusted = $false
               Env = @{ BEACON_OTLP_FORWARD_ENDPOINT = 'https://env.example.com'; BEACON_OTLP_FORWARD_HEADERS_FILE = (Join-Path $work 'missing-headers') }
               Want = @(); Warn = $false; LogHas = 'BEACON_OTLP_FORWARD_HEADERS_FILE names is missing' }
        )
        foreach ($case in $cases) {
            Remove-Item -LiteralPath $argsFile -ErrorAction SilentlyContinue
            Get-ChildItem -LiteralPath $work -Filter 'beacon-package-install-*.log' -ErrorAction SilentlyContinue | Remove-Item -Force
            if (Test-Path -LiteralPath $testPolicy) { Remove-Item -LiteralPath $testPolicy -Recurse -Force }
            New-Item -Path $testPolicy -Force | Out-Null
            New-ItemProperty -LiteralPath $testPolicy -Name 'BEACON_OTLP_FORWARD_PROTOCOL' -Value 'http/protobuf' | Out-Null
            if ($case.Policy) {
                New-ItemProperty -LiteralPath $testPolicy -Name 'BEACON_OTLP_FORWARD_ENDPOINT' -Value 'https://policy.example.com' | Out-Null
                New-ItemProperty -LiteralPath $testPolicy -Name 'BEACON_OTLP_FORWARD_HEADERS' -PropertyType MultiString `
                    -Value @('# managed by SCCM', 'x-tenant=devtools', "VL-Stream-Fields=$headersSecret") | Out-Null
            }
            $acl = Get-Acl -Path $testPolicy
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRuleSpecific($rule) }
            $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier($currentSid)))
            foreach ($sid in @('S-1-5-18', 'S-1-5-32-544', $currentSid)) {
                $rule = New-Object System.Security.AccessControl.RegistryAccessRule(
                    (New-Object System.Security.Principal.SecurityIdentifier($sid)),
                    [System.Security.AccessControl.RegistryRights]::FullControl,
                    [System.Security.AccessControl.AccessControlType]::Allow)
                [void]$acl.AddAccessRule($rule)
            }
            Set-Acl -Path $testPolicy -AclObject $acl
            if ($case.Trusted) { $env:BEACON_POLICY_TEST_TRUSTED_SIDS = $currentSid } else { Remove-Item Env:BEACON_POLICY_TEST_TRUSTED_SIDS -ErrorAction SilentlyContinue }
            foreach ($name in @('BEACON_OTLP_FORWARD', 'BEACON_OTLP_FORWARD_ENDPOINT', 'BEACON_OTLP_FORWARD_CONTENT', 'BEACON_OTLP_FORWARD_HEADERS', 'BEACON_OTLP_FORWARD_HEADERS_FILE')) {
                [Environment]::SetEnvironmentVariable($name, $case.Env[$name])
            }

            & $shell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $scriptDir 'install-endpoint.ps1') *> $null
            $installCall = @(Get-Content -LiteralPath $argsFile -ErrorAction SilentlyContinue) | Where-Object { $_ -match '^endpoint install ' } | Select-Object -First 1
            if (-not $installCall) {
                Fail "OTLP forward $($case.Name): install-endpoint.ps1 did not run endpoint install"
                continue
            }
            $words = @(-split $installCall)
            $got = @()
            for ($i = 0; $i -lt $words.Count; $i++) {
                if ($words[$i] -like '--*otlp-forward*') {
                    $got += $words[$i]
                    if ($words[$i] -ne '--no-otlp-forward' -and $i + 1 -lt $words.Count) { $got += $words[$i + 1]; $i++ }
                }
            }
            if (($got -join ' ') -ne ($case.Want -join ' ')) {
                Fail "OTLP forward $($case.Name): endpoint install got '$($got -join ' ')', want '$($case.Want -join ' ')'"
            }
            $log = Get-ChildItem -LiteralPath $work -Filter 'beacon-package-install-*.log' | Select-Object -First 1
            $logText = if ($log) { Get-Content -Raw -LiteralPath $log.FullName } else { '' }
            if ($logText -match [regex]::Escape($headersSecret) -or $logText -match [regex]::Escape('devtools') -or $logText -match 's3cret') {
                Fail "OTLP forward $($case.Name): the package log contained a header value"
            }
            $warned = $logText -match [regex]::Escape('skipped the OTLP forward settings because BEACON_OTLP_FORWARD_HEADERS')
            if ($warned -ne $case.Warn) {
                Fail "OTLP forward $($case.Name): ACL warning logged is $warned, want $($case.Warn)"
            }
            if ($case.LogHas -and $logText -notmatch [regex]::Escape($case.LogHas)) {
                Fail "OTLP forward $($case.Name): the package log does not say '$($case.LogHas)'"
            }
        }
        Write-Output 'ok: OTLP forward settings from the environment or a trusted policy key reach endpoint install, header values stay out of the log, and unset passes nothing'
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
# beacon-netd ships in the MSI as it does in the .pkg, and a build without it fails rather than
# producing a package whose `beacon endpoint proxy enable` finds no daemon.
if ($wxs -notmatch [regex]::Escape('bin\beacon-netd.exe') -or $build -notmatch [regex]::Escape("'bin\beacon-netd.exe'") -or
    $build -notmatch [regex]::Escape('[Parameter(Mandatory = $true)][string]$NetdExe')) {
    Fail "the MSI no longer ships bin\beacon-netd.exe, or build-msi.ps1 no longer requires -NetdExe"
}
# The uninstall step must free beacon-netd.exe for an upgrade (its service is stopped and removed by
# `endpoint uninstall`, or by the fallback here), and a removal must not leave beacon-netd's trust or
# proxy settings behind once beacon.exe is gone.
if ($uninstall -notmatch [regex]::Escape("Stop-BeaconService -Name 'BeaconNetd'")) {
    Fail "uninstall-endpoint.ps1 no longer stops the BeaconNetd service before the package replaces beacon-netd.exe"
}
if ($uninstall -notmatch [regex]::Escape("@('endpoint', 'proxy', 'disable', '--system')")) {
    Fail "uninstall-endpoint.ps1 no longer finishes disabling beacon-netd on a removal"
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
