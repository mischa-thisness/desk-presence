#Requires -RunAsAdministrator
param(
    # Also delete %USERPROFILE%\.config\desk-presence (config.json, secret.hex, agent_token, status and logs).
    # Off by default: the same secret.hex is shared with the other nodes and config.json may hold your tuning.
    [switch]$RemoveUserState
)
$ErrorActionPreference = "Continue"
$Clsid = "{7B9E4301-7468-6973-6E65-73732E757303}"
$DataDir = "C:\ProgramData\DeskPresence"
$UserStateDir = Join-Path $env:USERPROFILE ".config\desk-presence"

# Deletes a folder without ever following a junction or symlink: a linked folder (or a link inside it) is
# unlinked, never emptied. Windows PowerShell's Remove-Item -Recurse can descend into junctions.
function Remove-TreeNoFollow([IO.FileSystemInfo]$Item) {
    $isLink = [bool]($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)
    if ($Item -is [IO.DirectoryInfo]) {
        if (-not $isLink) {
            foreach ($child in $Item.GetFileSystemInfos()) { Remove-TreeNoFollow $child }
        }
        [IO.Directory]::Delete($Item.FullName)
    } else {
        if (-not $isLink) { $Item.Attributes = [IO.FileAttributes]::Normal }
        [IO.File]::Delete($Item.FullName)
    }
}

function Remove-FolderNoFollow([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return "absent" }
    try {
        Remove-TreeNoFollow (Get-Item -LiteralPath $Path -Force)
        return "removed"
    } catch {
        return "FAILED ($($_.Exception.Message))"
    }
}

Stop-ScheduledTask -TaskName "DeskPresence" -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "DeskPresence" -Confirm:$false -ErrorAction SilentlyContinue
Stop-Process -Name "DeskPresenceService" -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 1200

Remove-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$Clsid" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path "HKLM:\SOFTWARE\Classes\CLSID\$Clsid" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path "C:\Windows\System32\DeskPresenceCP.dll" -Force -ErrorAction SilentlyContinue
if ($env:ProgramFiles) { Remove-Item -Path (Join-Path $env:ProgramFiles "DeskPresence") -Recurse -Force -ErrorAction SilentlyContinue }

# The ProgramData folder holds the DPAPI credential (cred.dpapi), the system copy of the shared secret
# (secret.hex) and the provider's cp.log; none of it is useful once the provider is gone.
$dataResult = Remove-FolderNoFollow $DataDir

Write-Host "DeskPresence scheduled task, service files and Credential Provider unregistered."
Write-Host "  $DataDir (cred.dpapi, secret.hex, cp.log): $dataResult"
if (Test-Path "C:\Windows\System32\DeskPresenceCP.dll") {
    Write-Host "  C:\Windows\System32\DeskPresenceCP.dll is still in use by LogonUI; it is no longer registered. Delete it after a restart."
}
if ($RemoveUserState) {
    Write-Host "  $UserStateDir (config, secret.hex, agent_token, logs): $(Remove-FolderNoFollow $UserStateDir)"
} elseif (Test-Path -LiteralPath $UserStateDir) {
    Write-Host "  Kept $UserStateDir (config.json, secret.hex, agent_token, logs)."
    Write-Host "  Re-run with -RemoveUserState to delete it. The same secret.hex is used by your other DeskPresence nodes:"
    Write-Host "  if this machine is being retired or was compromised, rotate the secret on all of them."
}
