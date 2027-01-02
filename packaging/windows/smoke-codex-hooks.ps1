# Checks Beacon's managed Codex hooks against an installed MSI.
#
#   -Phase installed  %ProgramData%\OpenAI\Codex\hooks.json runs Beacon's Codex hooks through
#                     PowerShell's call operator, the binary they name is there, and only SYSTEM,
#                     Administrators or TrustedInstaller may change the folder, the file or the binary:
#                     Codex runs these hooks for every account, so a hook another account could edit
#                     would run that account's command as everyone.
#   -Phase removed    an uninstall took Beacon's entries out again.
param(
    [Parameter(Mandatory = $true)][ValidateSet('installed', 'removed')][string]$Phase
)

$ErrorActionPreference = 'Stop'

$codexDir = Join-Path $env:ProgramData 'OpenAI\Codex'
$hooksPath = Join-Path $codexDir 'hooks.json'
$subcommands = @('codex-session-context', 'codex-assistant-response', 'subagent-start', 'subagent-stop')

# SYSTEM, Administrators, TrustedInstaller.
$trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
# WriteData, AppendData, WriteExtendedAttributes, DeleteSubdirectoriesAndFiles, WriteAttributes,
# Delete, ChangePermissions, TakeOwnership.
$writeRights = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000

function Assert-OnlyAdministratorsWrite([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($trusted -notcontains $owner) { throw "$Path is owned by $owner, not an administrator" }
    foreach ($rule in $acl.Access) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        if ($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        if ($trusted -contains $sid) { continue }
        if (([int]$rule.FileSystemRights -band $writeRights) -ne 0) {
            throw "$Path lets $($rule.IdentityReference) ($sid) change it: $($rule.FileSystemRights)"
        }
    }
    Write-Output "only administrators may change $Path"
}

function Get-BeaconCodexCommands {
    if (-not (Test-Path -LiteralPath $hooksPath)) { return @() }
    $doc = Get-Content -Raw -LiteralPath $hooksPath | ConvertFrom-Json
    $commands = @()
    foreach ($event in @('SessionStart', 'Stop', 'SubagentStart', 'SubagentStop')) {
        foreach ($group in @($doc.hooks.$event)) {
            foreach ($hook in @($group.hooks)) {
                if ($hook.command -match 'beacon-hooks' -and $hook.command -match '--platform codex') { $commands += $hook.command }
            }
        }
    }
    return $commands
}

$commands = @(Get-BeaconCodexCommands)
switch ($Phase) {
    'installed' {
        if (-not (Test-Path -LiteralPath $hooksPath)) { throw "the install wrote no $hooksPath" }
        Get-Content -Raw -LiteralPath $hooksPath | Write-Output
        foreach ($sub in $subcommands) {
            $match = @($commands | Where-Object { $_.TrimEnd().EndsWith(" $sub") })
            if ($match.Count -ne 1) { throw "$hooksPath has $($match.Count) Beacon commands for $sub, want 1" }
            # Codex runs a Windows hook through `powershell -Command`, which only starts a quoted path
            # behind the call operator.
            if ($match[0] -notmatch "^& '") { throw "the $sub command does not start with PowerShell's call operator: $($match[0])" }
        }
        $binary = [regex]::Match($commands[0], "^& '((?:[^']|'')+)'").Groups[1].Value -replace "''", "'"
        if (-not (Test-Path -LiteralPath $binary)) { throw "the managed hooks run $binary, which is not there" }
        Assert-OnlyAdministratorsWrite $codexDir
        Assert-OnlyAdministratorsWrite $hooksPath
        Assert-OnlyAdministratorsWrite $binary
    }
    'removed' {
        if ($commands.Count -ne 0) {
            Get-Content -Raw -LiteralPath $hooksPath | Write-Output
            throw "uninstall left Beacon's Codex hooks in $hooksPath"
        }
        Write-Output "no Beacon Codex hooks left in $hooksPath"
    }
}
exit 0
