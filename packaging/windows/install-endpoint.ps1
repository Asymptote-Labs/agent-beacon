# Installs the Beacon endpoint in system mode on Windows.
#
# Called by the MSI's install custom action, and usable directly for fleet tooling (Intune, SCCM, a
# login script). Configuration is environment-first, matching packaging/linux/install-endpoint.sh and
# packaging/macos/install-endpoint.sh so a mixed fleet has one contract rather than three.
#
# There is deliberately only one definition of what a system install means. The MSI runs this script
# rather than invoking beacon.exe with its own flag list, exactly as the .deb and .rpm postinstall
# scripts call install-endpoint.sh -- two lists of flags that must agree is a thing that stops
# agreeing.
[CmdletBinding()]
param(
    # The MSI's UILevel property (2 none, 3 basic, 4 reduced, 5 full), passed by its custom action so
    # this script can tell a person running the installer from a silent fleet deployment. Empty when
    # fleet tooling runs the script directly, which counts as unattended.
    [string]$UiLevel = ''
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'package-common.ps1')
Open-BeaconPackageLog 'install'

# Bounds for the two calls below, generous because a slow machine must not fail an install: the first
# install starts the service, waits for the collector to answer, configures runtimes and reads up to
# 30 days of local session history. They exist so that a call that never returns fails the install
# with a record of where, instead of holding msiexec and the fleet tool behind it open indefinitely.
$installTimeoutSeconds = 600
$userConfigTimeoutSeconds = 300

function Get-EnvOrDefault {
    param([string]$Name, [string]$Default)
    $value = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($value)) { return $Default }
    return $value
}

# The install settings fleet tooling (Intune, Group Policy, SCCM) sets as registry policy: values
# named exactly like the BEACON_* variables the Linux and macOS install scripts read, under this key.
# The Windows counterpart of /etc/default/beacon on Linux and the com.beacon.endpoint managed
# preferences on macOS, because an MSI deployment cannot set the environment of its custom action.
# HKLM\SOFTWARE\Policies is writable only by administrators. BEACON_POLICY_KEY lets the packaging
# tests point elsewhere.
$policyKey = Get-EnvOrDefault 'BEACON_POLICY_KEY' 'HKLM:\SOFTWARE\Policies\Beacon\Endpoint'
$realPolicyKey = 'HKLM:\SOFTWARE\Policies\Beacon\Endpoint'
$policyTokenRejected = @{ Splunk = $false; Falcon = $false; OtlpForward = $false }

# Test-BeaconPolicy reports whether the policy key sets a value, even an empty one.
function Test-BeaconPolicy {
    param([string]$Name)
    if (-not (Test-Path -LiteralPath $policyKey)) { return $false }
    $item = Get-ItemProperty -LiteralPath $policyKey -Name $Name -ErrorAction SilentlyContinue
    return $null -ne $item
}

# A policy token is safe to consume only when the key owner and every applicable Allow ACE that can
# read or re-permission the key belong to SYSTEM or BUILTIN\Administrators. Deny ACEs do not make a
# broader Allow ACE safe, and inherit-only ACEs do not apply to this key.
function Test-BeaconPolicyTokenAcl {
    $script:BeaconPolicyAclError = ''
    try {
        $trustedSids = @('S-1-5-18', 'S-1-5-32-544')
        $testTrustedSids = [Environment]::GetEnvironmentVariable('BEACON_POLICY_TEST_TRUSTED_SIDS')
        # Packaging-test hook: an unelevated HKCU test key may trust the runner's account SID. Never
        # honor it for the real machine policy key, even if that path differs only in letter case.
        if (-not [string]::Equals($policyKey, $realPolicyKey, [StringComparison]::OrdinalIgnoreCase) -and
            -not [string]::IsNullOrWhiteSpace($testTrustedSids)) {
            $trustedSids += @($testTrustedSids -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        }

        # -Path, not -LiteralPath: Get-Acl -LiteralPath drops the registry provider and reports the
        # key missing. The key path names no wildcard characters.
        $acl = Get-Acl -Path $policyKey -ErrorAction Stop
        $rawAcl = New-Object System.Security.AccessControl.RawSecurityDescriptor($acl.GetSecurityDescriptorBinaryForm(), 0)
        if ($null -eq $rawAcl.DiscretionaryAcl) { return $false }

        $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if ($trustedSids -notcontains $ownerSid) { return $false }

        $queryValueMask = [uint32]1
        $writeDacMask = [uint32]262144
        $writeOwnerMask = [uint32]524288
        $genericReadMask = [uint32]2147483648
        $genericExecuteMask = [uint32]536870912
        $genericAllMask = [uint32]268435456
        $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
        foreach ($rule in $rules) {
            if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
            if (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }

            $rights = [uint32]([int64][int]$rule.RegistryRights -band 4294967295)
            $canReadValue = (($rights -band $queryValueMask) -ne 0 -or
                ($rights -band $genericReadMask) -ne 0 -or
                ($rights -band $genericExecuteMask) -ne 0 -or
                ($rights -band $genericAllMask) -ne 0)
            $canRepermission = (($rights -band $writeDacMask) -ne 0 -or
                ($rights -band $writeOwnerMask) -ne 0 -or
                ($rights -band $genericAllMask) -ne 0)
            if (($canReadValue -or $canRepermission) -and $trustedSids -notcontains $rule.IdentityReference.Value) {
                return $false
            }
        }
        return $true
    } catch {
        $script:BeaconPolicyAclError = $_.Exception.Message
        return $false
    }
}

# Get-BeaconSetting reads a documented install setting: the environment wins, then the policy key,
# then the default.
function Get-BeaconSetting {
    param([string]$Name, [string]$Default)
    $value = [Environment]::GetEnvironmentVariable($Name)
    if (-not [string]::IsNullOrWhiteSpace($value)) { return $value }
    if (Test-BeaconPolicy $Name) {
        $policy = [string](Get-ItemProperty -LiteralPath $policyKey -Name $Name).$Name
        if (-not [string]::IsNullOrWhiteSpace($policy)) {
            if ($Name -in @('BEACON_SPLUNK_HEC_TOKEN', 'BEACON_FALCON_HEC_TOKEN') -and
                -not (Test-BeaconPolicyTokenAcl)) {
                $provider = if ($Name -eq 'BEACON_SPLUNK_HEC_TOKEN') { 'Splunk' } else { 'Falcon' }
                $policyTokenRejected[$provider] = $true
                if ([string]::IsNullOrWhiteSpace($script:BeaconPolicyAclError)) {
                    Write-BeaconPackageLog ("skipped $provider forwarding settings because $Name from policy key $policyKey was rejected; " +
                        'the key owner or an applicable ACL entry is not trusted')
                } else {
                    Write-BeaconPackageLog ("skipped $provider forwarding settings because $Name from policy key $policyKey was rejected; " +
                        "the ACL could not be checked: $script:BeaconPolicyAclError")
                }
                return $Default
            }
            return $policy.Trim()
        }
    }
    return $Default
}

# Get-BeaconMultiSetting reads a setting that is a list of lines, the OTLP forward's headers: one
# name=value per line, so a value may hold commas. The environment wins, as a newline-separated
# string; then the policy key, as a REG_MULTI_SZ value (one header per string) or a REG_SZ value of
# lines. Blank lines and lines starting with # are left out. Header values can be credentials, so a
# policy value is taken only when the key passes the same ACL check as the HEC tokens; otherwise the
# whole forward is skipped (the endpoint keeps the one it has) and the log names only the key.
function Get-BeaconMultiSetting {
    param([string]$Name)
    $lines = @()
    $value = [Environment]::GetEnvironmentVariable($Name)
    if (-not [string]::IsNullOrWhiteSpace($value)) {
        $lines = @($value -split '\r?\n')
    } elseif (Test-BeaconPolicy $Name) {
        $policy = (Get-ItemProperty -LiteralPath $policyKey -Name $Name).$Name
        $policyLines = @($policy | ForEach-Object { [string]$_ -split '\r?\n' })
        if (@($policyLines | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
            if (-not (Test-BeaconPolicyTokenAcl)) {
                $policyTokenRejected['OtlpForward'] = $true
                if ([string]::IsNullOrWhiteSpace($script:BeaconPolicyAclError)) {
                    Write-BeaconPackageLog ("skipped the OTLP forward settings because $Name from policy key $policyKey was rejected; " +
                        'the key owner or an applicable ACL entry is not trusted')
                } else {
                    Write-BeaconPackageLog ("skipped the OTLP forward settings because $Name from policy key $policyKey was rejected; " +
                        "the ACL could not be checked: $script:BeaconPolicyAclError")
                }
                return @()
            }
            $lines = $policyLines
        }
    }
    # A line that is not name=value (an "Authorization: Bearer <token>" header, say) would fail
    # beacon.exe, whose error and the command line both reach the package log, so the whole forward
    # is skipped, as for a rejected key, and the log names the line by its number only. Dropping just
    # that line would leave a forward that sends without its credential.
    $headers = @()
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = ([string]$lines[$i]).Trim()
        if (-not $line -or $line.StartsWith('#')) { continue }
        if ($line -notmatch '^[^=:\s]+\s*=') {
            $policyTokenRejected['OtlpForward'] = $true
            Write-BeaconPackageLog ("skipped the OTLP forward settings because line $($i + 1) of $Name is not name=value; " +
                'the endpoint keeps the OTLP forward it has')
            return @()
        }
        $headers += $line
    }
    return $headers
}

# Get-BeaconHeadersFileProblem says why beacon.exe would refuse Path as its
# --otlp-forward-headers-file, or returns '' when it would take it, so a bad file skips the forward
# with a warning instead of failing the install (and rolling back the MSI). beacon.exe checks again
# (sysacl.ReadPrivateFile); this is the same rule: a regular file, not a link, owned by SYSTEM or
# Administrators (the install runs as one of them), whose access list lets no other account read,
# write or re-permission it, every line blank, a # comment, or name=value with no blank or colon in
# the name. It names lines by number, never by what they hold.
function Get-BeaconHeadersFileProblem {
    param([string]$Path)
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    } catch {
        return 'missing'
    }
    if ($item.PSIsContainer) { return 'not a regular file' }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return 'a link' }
    try {
        $trustedSids = @('S-1-5-18', 'S-1-5-32-544', [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
        $testTrustedSids = [Environment]::GetEnvironmentVariable('BEACON_POLICY_TEST_TRUSTED_SIDS')
        # The packaging tests' hook, honored only when the policy key is not the real one, as above.
        if (-not [string]::Equals($policyKey, $realPolicyKey, [StringComparison]::OrdinalIgnoreCase) -and
            -not [string]::IsNullOrWhiteSpace($testTrustedSids)) {
            $trustedSids += @($testTrustedSids -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        }
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if ($trustedSids -notcontains $owner) { return 'not owned by Administrators' }
        # Read data, write data, append, delete, change permissions, take ownership, and the generic
        # and maximum-allowed bits that can include them.
        # Decimal, as in Test-BeaconPolicyTokenAcl: PowerShell reads 0x80000000 as a negative Int32,
        # which [uint32] refuses. 851975 is 0x000D0007; then MAXIMUM_ALLOWED, GENERIC_ALL,
        # GENERIC_WRITE and GENERIC_READ.
        $exposeMask = [uint32]851975 -bor [uint32]33554432 -bor [uint32]268435456 -bor [uint32]1073741824 -bor [uint32]2147483648
        foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
            if (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
            $rights = [uint32]([int64][int]$rule.FileSystemRights -band 4294967295)
            if (($rights -band $exposeMask) -ne 0 -and $trustedSids -notcontains $rule.IdentityReference.Value) {
                return 'open to other accounts (give only SYSTEM and Administrators access to it)'
            }
        }
        # Decoded as beacon.exe decodes it (otlpForwardHeadersText): UTF-16 by its byte order mark,
        # which Windows PowerShell 5.1's Out-File and > write, else UTF-8. ReadAllLines would also
        # take a UTF-32 file beacon.exe cannot read.
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
            $text = [System.Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2)
        } elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) {
            $text = [System.Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $bytes.Length - 2)
        } else {
            $text = (New-Object System.Text.UTF8Encoding($false)).GetString($bytes).TrimStart([char]0xFEFF)
        }
        $lines = @($text -split "`n")
    } catch {
        return 'unreadable'
    }
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i].Trim()
        if (-not $line -or $line.StartsWith('#')) { continue }
        if ($line -notmatch '^[^=:\s]+\s*=') { return "not name=value at line $($i + 1)" }
    }
    return ''
}

# Get-BeaconVectorConfigProblem says why beacon.exe would refuse Path as its --vector-config, or
# returns '' when it would take it, so a bad file skips the custom Vector forwarder with a warning
# instead of failing the install (and rolling back the MSI). beacon.exe checks again
# (sysacl.ReadTrustedFile, vectorforwarder.ReadSource); this is the same rule: a regular file, not
# a link, owned by SYSTEM, Administrators or the running account, whose access list lets no other
# account write, delete or re-permission it, ending in .toml, .yaml, .yml, or .json.
function Get-BeaconVectorConfigProblem {
    param([string]$Path)
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    } catch {
        return 'missing'
    }
    if ($item.PSIsContainer) { return 'not a regular file' }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return 'a link' }
    $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant()
    if ($ext -notin @('.toml', '.yaml', '.yml', '.json')) {
        return 'not a .toml, .yaml, .yml, or .json file'
    }
    try {
        $trustedSids = @('S-1-5-18', 'S-1-5-32-544', [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
        $testTrustedSids = [Environment]::GetEnvironmentVariable('BEACON_POLICY_TEST_TRUSTED_SIDS')
        if (-not [string]::Equals($policyKey, $realPolicyKey, [StringComparison]::OrdinalIgnoreCase) -and
            -not [string]::IsNullOrWhiteSpace($testTrustedSids)) {
            $trustedSids += @($testTrustedSids -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        }
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if ($trustedSids -notcontains $owner) { return 'not owned by Administrators' }
        # Write data, append, write EA/attributes, delete, change permissions, take ownership,
        # access system security, maximum allowed, generic all, generic write (fileForbidden =
        # 0x010D0116 plus MAXIMUM_ALLOWED, GENERIC_ALL, GENERIC_WRITE).
        $writeMask = [uint32]17629462 -bor [uint32]33554432 -bor [uint32]268435456 -bor [uint32]1073741824
        foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
            if (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
            $rights = [uint32]([int64][int]$rule.FileSystemRights -band 4294967295)
            if (($rights -band $writeMask) -ne 0 -and $trustedSids -notcontains $rule.IdentityReference.Value) {
                return 'writable by other accounts (give only SYSTEM and Administrators write access to it)'
            }
        }
    } catch {
        return 'unreadable'
    }
    return ''
}

# The installed layout, which mirrors /opt/beacon: bin next to scripts, so the collector sits beside
# the CLI where DiscoverBinary looks for it first.
$installRoot = Get-EnvOrDefault 'BEACON_INSTALL_ROOT' (Join-Path $env:ProgramFiles 'Beacon')
$beaconBin = Get-EnvOrDefault 'BEACON_BIN' (Join-Path $installRoot 'bin\beacon.exe')

if (-not (Test-Path -LiteralPath $beaconBin)) {
    Write-BeaconPackageLog "beacon.exe was not found at $beaconBin"
    throw "beacon.exe was not found at $beaconBin"
}

$harnesses = Get-BeaconSetting 'BEACON_ENDPOINT_HARNESSES' ''
$grpcPort = Get-BeaconSetting 'BEACON_OTLP_GRPC_PORT' '4317'
$httpPort = Get-BeaconSetting 'BEACON_OTLP_HTTP_PORT' '4318'
$collector = Get-BeaconSetting 'BEACON_COLLECTOR' ''
$service = Get-BeaconSetting 'BEACON_SERVICE' ''
$noStart = Get-BeaconSetting 'BEACON_NO_START' '0'
$splunkHecEndpoint = Get-BeaconSetting 'BEACON_SPLUNK_HEC_ENDPOINT' ''
$splunkHecToken = Get-BeaconSetting 'BEACON_SPLUNK_HEC_TOKEN' ''
$splunkIndex = Get-BeaconSetting 'BEACON_SPLUNK_INDEX' ''
$splunkSource = Get-BeaconSetting 'BEACON_SPLUNK_SOURCE' ''
$splunkSourcetype = Get-BeaconSetting 'BEACON_SPLUNK_SOURCETYPE' ''
$splunkInsecureSkipVerify = Get-BeaconSetting 'BEACON_SPLUNK_INSECURE_SKIP_VERIFY' '0'
$splunkCaFile = Get-BeaconSetting 'BEACON_SPLUNK_CA_FILE' ''
$falconHecEndpoint = Get-BeaconSetting 'BEACON_FALCON_HEC_ENDPOINT' ''
$falconHecToken = Get-BeaconSetting 'BEACON_FALCON_HEC_TOKEN' ''
$falconIndex = Get-BeaconSetting 'BEACON_FALCON_INDEX' ''
$falconSource = Get-BeaconSetting 'BEACON_FALCON_SOURCE' ''
$falconSourcetype = Get-BeaconSetting 'BEACON_FALCON_SOURCETYPE' ''
$falconInsecureSkipVerify = Get-BeaconSetting 'BEACON_FALCON_INSECURE_SKIP_VERIFY' '0'
$falconCaFile = Get-BeaconSetting 'BEACON_FALCON_CA_FILE' ''
# The OTLP forward, the same settings the Linux and macOS install scripts read.
# BEACON_OTLP_FORWARD_ENDPOINT sets it, and every install then sets it again from these settings
# alone, since --otlp-forward-endpoint replaces the whole forward. BEACON_OTLP_FORWARD=0 removes it.
# With neither, nothing is passed and the endpoint keeps the forward it already has, headers
# included, so an upgrade never changes it. Headers come from BEACON_OTLP_FORWARD_HEADERS (Windows
# only, see Get-BeaconMultiSetting) or BEACON_OTLP_FORWARD_HEADERS_FILE, a file of name=value lines
# the CLI refuses unless only SYSTEM, Administrators and its owner can open it.
$otlpForward = (Get-BeaconSetting 'BEACON_OTLP_FORWARD' '').Trim()
$otlpForwardEndpoint = (Get-BeaconSetting 'BEACON_OTLP_FORWARD_ENDPOINT' '').Trim()
$otlpForwardProtocol = (Get-BeaconSetting 'BEACON_OTLP_FORWARD_PROTOCOL' '').Trim()
$otlpForwardContent = (Get-BeaconSetting 'BEACON_OTLP_FORWARD_CONTENT' '').Trim().ToLowerInvariant()
$otlpForwardHarnesses = (Get-BeaconSetting 'BEACON_OTLP_FORWARD_HARNESSES' '') -replace '\s', ''
$otlpForwardHeaders = @(Get-BeaconMultiSetting 'BEACON_OTLP_FORWARD_HEADERS')
$otlpForwardHeadersFile = Get-BeaconSetting 'BEACON_OTLP_FORWARD_HEADERS_FILE' ''
$otlpForwardInsecure = Get-BeaconSetting 'BEACON_OTLP_FORWARD_INSECURE' '0'
$otlpForwardInsecureSkipVerify = Get-BeaconSetting 'BEACON_OTLP_FORWARD_INSECURE_SKIP_VERIFY' '0'
$otlpForwardCaFile = Get-BeaconSetting 'BEACON_OTLP_FORWARD_CA_FILE' ''
# Custom Vector forwarder: BEACON_VECTOR_CONFIG points at an administrator-owned Vector config file
# (.toml, .yaml, .yml, or .json) to validate and run as BeaconVectorForwarder.
# BEACON_VECTOR_FORWARDER=0 removes it. With neither set, any existing custom Vector forwarder is
# kept and reconciled across upgrades. The same settings the Linux and macOS install scripts read.
$vectorForwarder = (Get-BeaconSetting 'BEACON_VECTOR_FORWARDER' '').Trim()
$vectorConfig = (Get-BeaconSetting 'BEACON_VECTOR_CONFIG' '').Trim()
# shared or restricted; empty keeps whatever the endpoint already has, so an upgrade never changes
# the mode. Restricted makes the SYSTEM collector the only writer of the runtime log: hooks send their
# events to it over a local named pipe, and only SYSTEM, Administrators and the beacon-log group can
# read the log. The same variable the Linux and macOS install scripts read.
$logAccess = Get-BeaconSetting 'BEACON_LOG_ACCESS' ''

# A first install defaults to restricted, as on Linux and macOS: an MSI is installed by an
# administrator for the whole machine, often by Intune or SCCM across a fleet, and that is the install
# that should make the collector the only writer of the runtime log without a second step. Only a
# genuinely first install: an existing system config (an upgrade, or a reinstall over a kept config)
# or a runtime log left by `uninstall --keep-logs` passes no mode, so this never narrows or widens an
# existing endpoint. And only where the collector will be a Windows service, as on Linux, where it
# must be a systemd one: with BEACON_SERVICE=none the collector is a supervised process nothing
# restarts or starts at boot, and a restricted log there would leave every hook event spooled in its
# user's profile whenever that process is down, where a shared log keeps taking them directly. So a
# supervised install stays shared unless BEACON_LOG_ACCESS=restricted asks for it. BEACON_LOG_ACCESS=
# shared opts a new install out.
$systemBase = Join-Path $env:ProgramData 'Beacon\Endpoint'
$systemConfig = Get-EnvOrDefault 'BEACON_SYSTEM_CONFIG' (Join-Path $systemBase 'config.json')
$systemLog = Get-EnvOrDefault 'BEACON_SYSTEM_LOG' (Join-Path $systemBase 'logs\runtime.jsonl')
$firstInstall = -not (Test-Path -LiteralPath $systemConfig) -and -not (Test-Path -LiteralPath $systemLog)
# The --service values that resolve to the Service Control Manager (service.ParseKind): empty and
# auto auto-detect, which for a system install on Windows is the SCM.
$windowsService = @('', 'auto', 'windows-service', 'windows', 'scm') -contains $service.Trim().ToLowerInvariant()
if ([string]::IsNullOrWhiteSpace($logAccess) -and $firstInstall -and $windowsService) { $logAccess = 'restricted' }

# Accounts to add to the beacon-log local group of a restricted log, comma-separated (DOMAIN\name).
# Set -- in the environment, or as a policy value, even an empty one -- it is exactly the list: a
# fleet sets an empty BEACON_LOG_READERS policy value so that nobody is ever added implicitly. Unset,
# a first install that a person ran from the installer's full interface adds the person signed in at
# the console, so whoever installed Beacon on their own machine can use the dashboard, beacon traces
# and beacon share without a second step. A silent install (msiexec /qn, which Intune and SCCM run)
# adds nobody. Members are only ever added, never removed.
$logReaders = [Environment]::GetEnvironmentVariable('BEACON_LOG_READERS')
if ([string]::IsNullOrWhiteSpace($logReaders)) {
    if (Test-BeaconPolicy 'BEACON_LOG_READERS') {
        $logReaders = [string](Get-ItemProperty -LiteralPath $policyKey -Name 'BEACON_LOG_READERS').BEACON_LOG_READERS
    } else {
        $logReaders = ''
        $interactive = 0
        [void][int]::TryParse($UiLevel, [ref]$interactive)
        if ($firstInstall -and $logAccess -eq 'restricted' -and $interactive -ge 4) {
            $console = Get-EnvOrDefault 'BEACON_CONSOLE_USER' ''
            if ([string]::IsNullOrWhiteSpace($console)) {
                try { $console = [string](Get-CimInstance -ClassName Win32_ComputerSystem).UserName } catch { $console = '' }
            }
            if (-not [string]::IsNullOrWhiteSpace($console)) { $logReaders = $console.Trim() }
        }
    }
}
# enabled or disabled: whether any account may run `beacon endpoint dashboard`. Empty keeps what the
# endpoint already has, so an upgrade never changes it. The same variable the Linux and macOS install
# scripts read. An unattended first install (msiexec /qn, which Intune and SCCM run, or anything
# below the installer's full interface, by the same test as BEACON_LOG_READERS above) defaults to
# disabled: that install sets up the machine for the people who use it, who should not be able to
# open a view of its telemetry unless the administrator says so. A person who installs from the
# full interface keeps the dashboard. BEACON_DASHBOARD=enabled or disabled decides either way.
$dashboard = Get-BeaconSetting 'BEACON_DASHBOARD' ''
$uiLevelValue = 0
[void][int]::TryParse($UiLevel, [ref]$uiLevelValue)
if ([string]::IsNullOrWhiteSpace($dashboard) -and $firstInstall -and $uiLevelValue -lt 4) { $dashboard = 'disabled' }
# 1, true or yes turns the scheduled session sync on and 0, false or no turns it off; empty keeps what
# the endpoint already has, so an upgrade never changes it. The same variable the Linux and macOS
# install scripts read.
$sessionSync = (Get-BeaconSetting 'BEACON_SESSION_SYNC' '').Trim()
# managed (the default) or user: where the install writes Beacon's Codex hooks, in Codex's system
# hooks file (%ProgramData%\OpenAI\Codex\hooks.json) or in each person's ~/.codex/hooks.json. Empty
# keeps what the endpoint already has. The same variable the Linux and macOS install scripts read.
$codexHooks = (Get-BeaconSetting 'BEACON_CODEX_HOOKS' '').Trim()
# user (the default) or managed: whether the install also pins Claude Code's and Codex's telemetry
# in their administrator settings, which a person's own settings do not override
# (%ProgramFiles%\ClaudeCode\managed-settings.d and %ProgramData%\OpenAI\Codex\requirements.toml).
# The same variable the Linux and macOS install scripts read.
$runtimeTelemetry = (Get-BeaconSetting 'BEACON_RUNTIME_TELEMETRY' '').Trim()
# full (the default) or metadata: whether the telemetry settings Beacon writes for Claude Code and
# Codex ask them to export prompt text and tool details. The same variable the Linux and macOS
# install scripts read.
$runtimeTelemetryContent = (Get-BeaconSetting 'BEACON_RUNTIME_TELEMETRY_CONTENT' '').Trim()
$codexOtlpProtocol = (Get-BeaconSetting 'BEACON_CODEX_OTLP_PROTOCOL' '').Trim()
# delta (the default) or cumulative: the metrics temporality Beacon asks Claude Code for. The same
# variable the Linux and macOS install scripts read.
$claudeMetricsTemporality = (Get-BeaconSetting 'BEACON_CLAUDE_METRICS_TEMPORALITY' '').Trim()
# shared (the default) or restricted: whether every account may run the beacon CLI, or only
# administrators. Beacon applies it on macOS and Linux; on Windows the setting is recorded and has no
# effect yet. The same variable the Linux and macOS install scripts read.
$cliAccess = (Get-BeaconSetting 'BEACON_CLI_ACCESS' '').Trim()

# Auto-detected rather than required, so a manual invocation without BEACON_COLLECTOR still works.
# DiscoverBinary would find this on its own -- it is passed explicitly so that a failure says which
# collector was expected instead of "no collector found".
if ([string]::IsNullOrWhiteSpace($collector)) {
    $packaged = Join-Path $installRoot 'bin\beacon-otelcol.exe'
    if (Test-Path -LiteralPath $packaged) { $collector = $packaged }
}

# BEACON_ENDPOINT_HARNESSES is also what the signed-in person gets (--user-hooks, recorded for the
# per-user step): auto, the runtimes found in their own profile; off, nobody; or a list. off says
# nothing about this install's own runtimes, which it then detects as usual. Unset, it is not
# passed, so an upgrade keeps the endpoint's recorded user_hooks setting (auto when it records none).
$rootHarnesses = $harnesses
if ([string]::IsNullOrWhiteSpace($harnesses) -or ($harnesses -replace '\s', '') -ieq 'off') { $rootHarnesses = 'auto' }
$installArgs = @(
    'endpoint', 'install', '--system',
    '--harness', $rootHarnesses
)
if (-not [string]::IsNullOrWhiteSpace($harnesses)) { $installArgs += @('--user-hooks', $harnesses) }
$installArgs += @(
    '--otlp-grpc-port', $grpcPort,
    '--otlp-http-port', $httpPort
)
if (-not [string]::IsNullOrWhiteSpace($collector)) { $installArgs += @('--collector', $collector) }
# Empty means auto-detect, which on Windows resolves to the Service Control Manager for a system
# install. Passing it explicitly is for a fleet that wants the supervised fallback instead.
if (-not [string]::IsNullOrWhiteSpace($service)) { $installArgs += @('--service', $service) }
if ($noStart -in @('1', 'true', 'yes')) { $installArgs += '--no-start' }
if (-not [string]::IsNullOrWhiteSpace($logAccess)) { $installArgs += @('--log-access', $logAccess) }
if (-not [string]::IsNullOrWhiteSpace($logReaders)) { $installArgs += @('--log-readers', $logReaders.Trim()) }
if (-not [string]::IsNullOrWhiteSpace($dashboard)) { $installArgs += @('--dashboard', $dashboard) }
if (-not [string]::IsNullOrWhiteSpace($codexHooks)) { $installArgs += @('--codex-hooks', $codexHooks) }
if (-not [string]::IsNullOrWhiteSpace($runtimeTelemetry)) { $installArgs += @('--runtime-telemetry', $runtimeTelemetry) }
if (-not [string]::IsNullOrWhiteSpace($runtimeTelemetryContent)) { $installArgs += @('--runtime-telemetry-content', $runtimeTelemetryContent) }
if (-not [string]::IsNullOrWhiteSpace($codexOtlpProtocol)) { $installArgs += @('--codex-otlp-protocol', $codexOtlpProtocol) }
if (-not [string]::IsNullOrWhiteSpace($claudeMetricsTemporality)) { $installArgs += @('--claude-metrics-temporality', $claudeMetricsTemporality) }
if (-not [string]::IsNullOrWhiteSpace($cliAccess)) { $installArgs += @('--cli-access', $cliAccess) }
if (-not $policyTokenRejected['Splunk']) {
    if (-not [string]::IsNullOrWhiteSpace($splunkHecEndpoint)) { $installArgs += @('--splunk-hec-endpoint', $splunkHecEndpoint) }
    if (-not [string]::IsNullOrWhiteSpace($splunkHecToken)) { $installArgs += @('--splunk-hec-token', $splunkHecToken) }
    if (-not [string]::IsNullOrWhiteSpace($splunkIndex)) { $installArgs += @('--splunk-index', $splunkIndex) }
    if (-not [string]::IsNullOrWhiteSpace($splunkSource)) { $installArgs += @('--splunk-source', $splunkSource) }
    if (-not [string]::IsNullOrWhiteSpace($splunkSourcetype)) { $installArgs += @('--splunk-sourcetype', $splunkSourcetype) }
    if ($splunkInsecureSkipVerify -in @('1', 'true', 'yes')) { $installArgs += '--splunk-insecure-skip-verify' }
    if (-not [string]::IsNullOrWhiteSpace($splunkCaFile)) { $installArgs += @('--splunk-ca-file', $splunkCaFile) }
}
if (-not $policyTokenRejected['Falcon']) {
    if (-not [string]::IsNullOrWhiteSpace($falconHecEndpoint)) { $installArgs += @('--falcon-hec-endpoint', $falconHecEndpoint) }
    if (-not [string]::IsNullOrWhiteSpace($falconHecToken)) { $installArgs += @('--falcon-hec-token', $falconHecToken) }
    if (-not [string]::IsNullOrWhiteSpace($falconIndex)) { $installArgs += @('--falcon-index', $falconIndex) }
    if (-not [string]::IsNullOrWhiteSpace($falconSource)) { $installArgs += @('--falcon-source', $falconSource) }
    if (-not [string]::IsNullOrWhiteSpace($falconSourcetype)) { $installArgs += @('--falcon-sourcetype', $falconSourcetype) }
    if ($falconInsecureSkipVerify -in @('1', 'true', 'yes')) { $installArgs += '--falcon-insecure-skip-verify' }
    if (-not [string]::IsNullOrWhiteSpace($falconCaFile)) { $installArgs += @('--falcon-ca-file', $falconCaFile) }
}
$otlpForwardHeadersProblem = ''
if (-not [string]::IsNullOrWhiteSpace($otlpForwardEndpoint) -and -not [string]::IsNullOrWhiteSpace($otlpForwardHeadersFile)) {
    $otlpForwardHeadersProblem = Get-BeaconHeadersFileProblem $otlpForwardHeadersFile
}
if ($otlpForward -in @('0', 'false', 'no')) {
    if (-not [string]::IsNullOrWhiteSpace($otlpForwardEndpoint)) {
        Write-BeaconPackageLog 'beacon: BEACON_OTLP_FORWARD is off, so the OTLP forward is removed and BEACON_OTLP_FORWARD_ENDPOINT is ignored'
    }
    $installArgs += '--no-otlp-forward'
} elseif ($policyTokenRejected['OtlpForward']) {
    # Logged by Get-BeaconMultiSetting; the endpoint keeps the forward it has.
} elseif ($otlpForwardHeadersProblem) {
    # A file beacon.exe refuses would fail the install and roll the MSI back.
    Write-BeaconPackageLog ("beacon: ignoring the BEACON_OTLP_FORWARD_* settings: the file BEACON_OTLP_FORWARD_HEADERS_FILE names is " +
        "$otlpForwardHeadersProblem, so the endpoint keeps the OTLP forward it has")
} elseif (-not [string]::IsNullOrWhiteSpace($otlpForwardEndpoint)) {
    $installArgs += @('--otlp-forward-endpoint', $otlpForwardEndpoint)
    if (-not [string]::IsNullOrWhiteSpace($otlpForwardProtocol)) { $installArgs += @('--otlp-forward-protocol', $otlpForwardProtocol) }
    if (-not [string]::IsNullOrWhiteSpace($otlpForwardContent)) { $installArgs += @('--otlp-forward-content', $otlpForwardContent) }
    if (-not [string]::IsNullOrWhiteSpace($otlpForwardHarnesses)) { $installArgs += @('--otlp-forward-harness', $otlpForwardHarnesses) }
    foreach ($header in $otlpForwardHeaders) { $installArgs += @('--otlp-forward-header', $header) }
    if (-not [string]::IsNullOrWhiteSpace($otlpForwardHeadersFile)) { $installArgs += @('--otlp-forward-headers-file', $otlpForwardHeadersFile) }
    if ($otlpForwardInsecure -in @('1', 'true', 'yes')) { $installArgs += '--otlp-forward-insecure' }
    if ($otlpForwardInsecureSkipVerify -in @('1', 'true', 'yes')) { $installArgs += '--otlp-forward-insecure-skip-verify' }
    if (-not [string]::IsNullOrWhiteSpace($otlpForwardCaFile)) { $installArgs += @('--otlp-forward-ca-file', $otlpForwardCaFile) }
} elseif ($otlpForwardHeaders.Count -gt 0 -or
    -not [string]::IsNullOrWhiteSpace("$otlpForwardProtocol$otlpForwardContent$otlpForwardHarnesses$otlpForwardHeadersFile$otlpForwardCaFile") -or
    $otlpForwardInsecure -in @('1', 'true', 'yes') -or $otlpForwardInsecureSkipVerify -in @('1', 'true', 'yes')) {
    # A partial forward would fail the whole install; keeping the forward the endpoint has does not.
    Write-BeaconPackageLog 'beacon: ignoring the BEACON_OTLP_FORWARD_* settings: BEACON_OTLP_FORWARD_ENDPOINT is not set, so the endpoint keeps the OTLP forward it has'
}
if ($vectorForwarder -in @('0', 'false', 'no')) {
    if (-not [string]::IsNullOrWhiteSpace($vectorConfig)) {
        Write-BeaconPackageLog 'beacon: BEACON_VECTOR_FORWARDER is off, so the custom Vector forwarder is removed and BEACON_VECTOR_CONFIG is ignored'
    }
    $installArgs += '--no-vector-forwarder'
} elseif (-not [string]::IsNullOrWhiteSpace($vectorConfig)) {
    $vectorConfigProblem = Get-BeaconVectorConfigProblem $vectorConfig
    if ($vectorConfigProblem) {
        Write-BeaconPackageLog ("beacon: ignoring BEACON_VECTOR_CONFIG: the file BEACON_VECTOR_CONFIG names is " +
            "$vectorConfigProblem, so the endpoint keeps the custom Vector forwarder it has")
    } else {
        $installArgs += @('--vector-config', $vectorConfig)
    }
}
if ($sessionSync -in @('1', 'true', 'yes')) { $installArgs += '--session-sync' }
elseif ($sessionSync -in @('0', 'false', 'no')) { $installArgs += '--no-session-sync' }

# The access control on %ProgramData%\Beacon is applied by the install itself, not here, so a fleet
# that runs `beacon endpoint install --system` directly gets the same result as the MSI. It resets the
# directory even when it already exists -- %ProgramData% lets any user create a subdirectory, so one
# found there may belong to someone else -- to Administrators ownership with inheritance disabled:
# SYSTEM and Administrators full control, Users read and execute. The log directory adds only an
# inherit-only grant letting INTERACTIVE append to the runtime log files; ordinary users cannot add,
# delete or rename anything in it. In the restricted log access mode the log directory grants
# ordinary users nothing at all. Do not add an icacls grant here: a second, broader grant is how
# the log directory once became writable enough to redirect the collector's writes.
Write-BeaconPackageLog "beacon: installing the system endpoint"
# Tells the CLI this install came from the package, for its install telemetry (setup_path).
$env:BEACON_INSTALL_SOURCE = 'package'
$code = Invoke-BeaconBounded -Beacon $beaconBin -Arguments $installArgs -TimeoutSeconds $installTimeoutSeconds
if ($code -ne 0) {
    Write-BeaconPackageLog "beacon endpoint install failed with exit code $code; log: $script:BeaconPackageLogPath"
    Close-BeaconPackageLog
    throw "beacon endpoint install failed with exit code $code"
}

# A system endpoint runs elevated, and the install above configured *this* account's Claude Code and
# Codex settings. For an MSI that account is whoever ran the installer, or SYSTEM when a management
# tool deployed it -- neither of which is necessarily the person at the keyboard. This second step
# resolves that person and configures their runtime.
#
# Without it the collector runs perfectly and captures nothing anyone cares about. That is not
# hypothetical: it is exactly what the Linux package did before the equivalent step was added.
#
# Non-fatal, and it says why when it cannot. An unattended install may have no interactive user at
# all, which is a legitimate outcome rather than a failure.
Write-BeaconPackageLog "beacon: configuring the interactive user's agent runtime"
$userConfigArgs = @('endpoint', 'user-config', 'repair-installed', '--system')
if (-not [string]::IsNullOrWhiteSpace($harnesses)) { $userConfigArgs += @('--harness', $harnesses) }
# The step sets up every signed-in person in turn, each bounded at a minute by beacon itself, so a
# machine with several people signed in (a Remote Desktop host) gets a minute more for each of them.
# A session is counted by its shell: Explorer runs in every signed-in session, disconnected included.
$signedIn = @(Get-CimInstance Win32_Process -Filter "Name = 'explorer.exe'" -ErrorAction SilentlyContinue |
    Select-Object -ExpandProperty SessionId -Unique | Where-Object { $_ -ne 0 }).Count
$userConfigTimeoutSeconds += 60 * [Math]::Max(0, $signedIn - 1)
$code = Invoke-BeaconBounded -Beacon $beaconBin -Arguments $userConfigArgs -TimeoutSeconds $userConfigTimeoutSeconds
if ($code -ne 0) {
    Write-BeaconPackageLog ("beacon: could not configure the interactive user's agent runtime (exit $code); " +
        "run 'beacon endpoint user-config repair-installed --system' once logged in")
}

Write-BeaconPackageLog "beacon: endpoint installed. Check it with: beacon endpoint status --system"
Close-BeaconPackageLog
