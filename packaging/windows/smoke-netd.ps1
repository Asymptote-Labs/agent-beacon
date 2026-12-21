# End-to-end check of beacon-netd on an installed Windows endpoint: what `beacon endpoint proxy
# enable --system` changes on the machine, that an MSI upgrade keeps it, and that disable and a
# removal of the MSI put the machine back exactly as it was. Run elevated, which the CI runner is;
# each phase runs at its point in the job.
#
#   -Phase enable          after the first install: snapshot the LocalMachine Root store and the four
#                          registry values enable sets, enable, and check the service, its health
#                          and PAC endpoints, the CA's trust and the registry
#   -Phase after-upgrade   after the MSI upgrade: still enabled, the service registered again and
#                          running the new package's beacon-netd.exe, trust and registry untouched
#   -Phase disable         disable: the Root store and the registry values equal the snapshot, and
#                          the service and the state directory are gone; then enable again, so the
#                          removal below has something to undo
#   -Phase after-uninstall after the MSI removal: the same, with nothing of beacon-netd left
#
# Enabling sets a machine-wide proxy auto-configuration on the runner. Its PAC file sends only the
# listed hosts (claude.ai, chatgpt.com and the like) to beacon-netd and returns DIRECT for everything
# else, and a client that cannot fetch it connects directly, so the runner's own traffic is not
# disturbed. Nothing here talks to the listed hosts.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('enable', 'after-upgrade', 'disable', 'after-uninstall')]
    [string]$Phase
)

$ErrorActionPreference = 'Stop'

$beacon = Join-Path $env:ProgramFiles 'Beacon\bin\beacon.exe'
$netdExe = Join-Path $env:ProgramFiles 'Beacon\bin\beacon-netd.exe'
$service = 'BeaconNetd'
$stateDir = Join-Path $env:ProgramData 'Beacon\Endpoint\netd'
$work = Join-Path $env:RUNNER_TEMP 'netd-smoke'
$snapshotFile = Join-Path $work 'snapshot.json'
$base = 'http://127.0.0.1:8899'

# The four values enable writes, as netd's winproxy.go names them, all in the 64-bit view.
$values = @(
    @{ Key = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections'; Name = 'DefaultConnectionSettings' },
    @{ Key = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections'; Name = 'SavedLegacySettings' },
    @{ Key = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'; Name = 'AutoConfigURL' },
    @{ Key = 'SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'; Name = 'ProxySettingsPerUser' }
)

function Invoke-Beacon {
    param([string[]]$Arguments)
    $out = & $beacon @Arguments 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        Write-Output $out
        throw "beacon $($Arguments -join ' ') exited $LASTEXITCODE"
    }
    return $out
}

# Each value as kind and exact bytes (or text), or 'absent'.
function Get-RegistrySnapshot {
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $out = [ordered]@{}
    try {
        foreach ($v in $values) {
            $label = "$($v.Key)\$($v.Name)"
            $key = $hklm.OpenSubKey($v.Key)
            if ($null -eq $key) { $out[$label] = 'absent'; continue }
            try {
                $names = $key.GetValueNames()
                if ($names -notcontains $v.Name) { $out[$label] = 'absent'; continue }
                $kind = $key.GetValueKind($v.Name)
                $raw = $key.GetValue($v.Name, $null, 'DoNotExpandEnvironmentNames')
                if ($raw -is [byte[]]) {
                    $out[$label] = "${kind}:" + [Convert]::ToBase64String($raw)
                } else {
                    $out[$label] = "${kind}:$raw"
                }
            } finally {
                $key.Close()
            }
        }
    } finally {
        $hklm.Close()
    }
    return $out
}

function Get-RootThumbprints {
    return @(Get-ChildItem -LiteralPath 'Cert:\LocalMachine\Root' | ForEach-Object { $_.Thumbprint.ToUpperInvariant() } | Sort-Object -Unique)
}

function Get-Status {
    # Standard output only, so a notice on stderr cannot break the JSON.
    $json = & $beacon endpoint proxy status --system --json 2>$null | Out-String
    if ($LASTEXITCODE -ne 0) { throw "beacon endpoint proxy status --system --json exited $LASTEXITCODE" }
    return ($json | ConvertFrom-Json)
}

function Get-Http {
    param([string]$Path)
    # -NoProxy: the request is to loopback and must not depend on the proxy configuration under test.
    return Invoke-WebRequest -Uri "$base$Path" -NoProxy -UseBasicParsing -TimeoutSec 10
}

function Assert-Enabled {
    param([string]$When)
    $query = (& sc.exe query $service 2>&1 | Out-String)
    $global:LASTEXITCODE = 0
    if ($query -notmatch 'RUNNING') {
        Write-Output $query
        Invoke-Beacon @('endpoint', 'proxy', 'status', '--system') | Write-Output
        throw "${When}: the $service service is not running"
    }
    $config = (& sc.exe qc $service 2>&1 | Out-String)
    $global:LASTEXITCODE = 0
    if ($config -notmatch [regex]::Escape($netdExe)) {
        Write-Output $config
        throw "${When}: the $service service does not run $netdExe"
    }

    $health = $null
    for ($i = 0; $i -lt 30; $i++) {
        try { $health = Get-Http '/healthz'; if ($health.StatusCode -eq 200) { break } } catch { Start-Sleep -Seconds 1 }
    }
    if ($null -eq $health -or $health.StatusCode -ne 200) { throw "${When}: $base/healthz does not answer" }

    $pac = Get-Http '/proxy.pac'
    # PowerShell hands back bytes for a content type it does not know as text, as the PAC file's is.
    $text = if ($pac.Content -is [byte[]]) { [System.Text.Encoding]::UTF8.GetString($pac.Content) } else { [string]$pac.Content }
    if ($pac.StatusCode -ne 200 -or $text -notmatch 'FindProxyForURL' -or $text -notmatch 'claude\.ai' -or $text -notmatch 'return "DIRECT"') {
        Write-Output $text
        throw "${When}: $base/proxy.pac is not beacon-netd's PAC file"
    }

    $status = Get-Status
    if (-not $status.enabled -or -not $status.service.running -or -not $status.answering -or -not $status.ca_trusted) {
        $status | ConvertTo-Json -Depth 10 | Write-Output
        throw "${When}: status does not report beacon-netd enabled, running, answering and trusted"
    }
    $thumb = ([string]$status.state.ca.sha1).ToUpperInvariant()
    if (-not $thumb -or (Get-RootThumbprints) -notcontains $thumb) {
        throw "${When}: the CA ($thumb) is not in the LocalMachine Root store"
    }
    $ca = Get-Item -LiteralPath "Cert:\LocalMachine\Root\$thumb"
    Write-Output "CA in Root: $($ca.Subject)"
    $nc = $ca.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.30' }
    if ($null -eq $nc -or -not $nc.Critical) { throw "${When}: the trusted CA carries no critical name constraints" }

    $reg = Get-RegistrySnapshot
    $reg.GetEnumerator() | ForEach-Object { Write-Output "  $($_.Key) = $($_.Value)" }
    if ($reg['SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\AutoConfigURL'] -ne "String:$base/proxy.pac") {
        throw "${When}: HKLM AutoConfigURL does not name beacon-netd's PAC file"
    }
    if ($reg['SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\ProxySettingsPerUser'] -ne 'DWord:0') {
        throw "${When}: ProxySettingsPerUser is not 0, so accounts keep their own settings"
    }
    $conn = [Convert]::FromBase64String(($reg['SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections\DefaultConnectionSettings'] -split ':', 2)[1])
    if ([System.Text.Encoding]::ASCII.GetString($conn) -notmatch [regex]::Escape("$base/proxy.pac")) {
        throw "${When}: DefaultConnectionSettings does not name beacon-netd's PAC file"
    }
    Write-Output "${When}: beacon-netd enabled, running, answering, CA trusted, registry set"
}

# Regression check for NP-06: stopping BeaconNetd must leave port 8899 persistently reserved in the
# Windows TCP stack so an unassociated socket cannot bind it during downtime, and starting the
# service again must succeed using the reservation token.
function Assert-PortReservedDuringDowntime {
    param([string]$When)
    Stop-Service -Name $service -Force
    (Get-Service -Name $service).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    $claimed = $false
    $listener = $null
    try {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 8899)
        $listener.Start()
        $claimed = $true
    } catch {
        Write-Output "${When}: unassociated bind on 127.0.0.1:8899 while stopped was rejected as expected: $($_.Exception.Message)"
    } finally {
        if ($null -ne $listener) { try { $listener.Stop() } catch {} }
    }
    if ($claimed) {
        throw "${When}: port 8899 was claimable without the reservation token while $service was stopped (NP-06)"
    }
    Start-Service -Name $service
    (Get-Service -Name $service).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
    Assert-Enabled "${When} (after restart)"
}

function Assert-Restored {
    param([string]$When)
    $snap = Get-Content -Raw -LiteralPath $snapshotFile | ConvertFrom-Json
    $query = (& sc.exe query $service 2>&1 | Out-String)
    $global:LASTEXITCODE = 0
    if ($query -notmatch '1060') {
        Write-Output $query
        throw "${When}: the $service service still exists"
    }
    if (Test-Path -LiteralPath $stateDir) {
        Get-ChildItem -LiteralPath $stateDir -Recurse -Force -ErrorAction SilentlyContinue | Out-String | Write-Output
        throw "${When}: beacon-netd's state directory $stateDir is still there"
    }

    $reg = Get-RegistrySnapshot
    $diff = @()
    foreach ($label in $snap.registry.PSObject.Properties.Name) {
        if ($reg[$label] -ne $snap.registry.$label) {
            $diff += "$label`n    before: $($snap.registry.$label)`n    after:  $($reg[$label])"
        }
    }
    if ($diff.Count -gt 0) {
        $diff | Write-Output
        throw "${When}: the registry values enable changes are not what they were before enable"
    }

    $before = @($snap.root)
    $after = Get-RootThumbprints
    $removed = @($before | Where-Object { $after -notcontains $_ })
    $added = @($after | Where-Object { $before -notcontains $_ })
    if ($removed.Count -gt 0) { throw "${When}: certificates removed from LocalMachine Root: $($removed -join ', ')" }
    if (@($snap.cas | Where-Object { $after -contains $_ }).Count -gt 0) {
        throw "${When}: a CA beacon-netd created is still trusted: $($snap.cas -join ', ')"
    }
    foreach ($thumb in $added) {
        $cert = Get-Item -LiteralPath "Cert:\LocalMachine\Root\$thumb"
        # Windows adds Microsoft-distributed roots on its own when a chain needs one (automatic root
        # update), which the runner's own traffic can trigger. Only a Beacon certificate is ours.
        if ($cert.Subject -match 'O=Beacon\b') { throw "${When}: a Beacon certificate is still trusted: $($cert.Subject) ($thumb)" }
        Write-Output "note: Windows added a root on its own while the job ran: $($cert.Subject) ($thumb)"
    }
    # Verify the persistent TCP port reservation was removed so plain sockets can bind 8899 again.
    $probe = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 8899)
    try {
        $probe.Start()
    } finally {
        $probe.Stop()
    }
    Write-Output "${When}: Root store, registry, and port reservation are as before enable; no service, no state"
}

# The CAs this run trusted, so after-uninstall can tell they are gone however often enable ran.
function Add-CA {
    $snap = Get-Content -Raw -LiteralPath $snapshotFile | ConvertFrom-Json
    $thumb = ([string](Get-Status).state.ca.sha1).ToUpperInvariant()
    $snap.cas = @(@($snap.cas) + $thumb | Where-Object { $_ } | Sort-Object -Unique)
    $snap | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $snapshotFile -Encoding utf8
}

switch ($Phase) {
    'enable' {
        if (-not (Test-Path -LiteralPath $netdExe)) { throw "beacon-netd.exe is not installed at $netdExe" }
        New-Item -ItemType Directory -Force -Path $work | Out-Null
        $snap = [ordered]@{ registry = (Get-RegistrySnapshot); root = (Get-RootThumbprints); cas = @() }
        $snap | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $snapshotFile -Encoding utf8
        Write-Output "before enable:"
        $snap.registry.GetEnumerator() | ForEach-Object { Write-Output "  $($_.Key) = $($_.Value)" }
        Write-Output "  LocalMachine Root: $($snap.root.Count) certificates"

        # Not enabled: the install must never enable beacon-netd on its own.
        $status = Get-Status
        if ($status.enabled) { throw "beacon-netd is enabled before anyone enabled it" }

        Invoke-Beacon @('endpoint', 'proxy', 'enable', '--system', '--yes') | Write-Output
        Add-CA
        Assert-Enabled 'after enable'
        Assert-PortReservedDuringDowntime 'after enable'
    }
    'after-upgrade' {
        Assert-Enabled 'after the upgrade'
        Assert-PortReservedDuringDowntime 'after the upgrade'
        Add-CA
    }
    'disable' {
        Invoke-Beacon @('endpoint', 'proxy', 'disable', '--system') | Write-Output
        Assert-Restored 'after disable'
        # Enabled again, so the MSI removal has something to undo.
        Invoke-Beacon @('endpoint', 'proxy', 'enable', '--system', '--yes') | Write-Output
        Add-CA
        Assert-Enabled 'after enabling again'
    }
    'after-uninstall' {
        Assert-Restored 'after the MSI removal'
        if (Test-Path -LiteralPath $netdExe) { throw "the removal left $netdExe" }
    }
}
exit 0
