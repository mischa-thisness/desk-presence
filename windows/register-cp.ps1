#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$DllSrc = "$Root\publish\cp\DeskPresenceCP.dll"
$DllDst = "C:\Windows\System32\DeskPresenceCP.dll"
$Clsid = "{7B9E4301-7468-6973-6E65-73732E757303}"
$SvcSrc = "$Root\publish\service"
# The elevated logon task must only run code that standard users cannot replace, so the daemon is copied
# out of the (user-writable) repo into %ProgramFiles%, which inherits the Administrators/SYSTEM-only write ACL.
if (-not $env:ProgramFiles) { throw "ProgramFiles is not set." }
$InstallDir = Join-Path $env:ProgramFiles "DeskPresence"
$svcExe = Join-Path $InstallDir "DeskPresenceService.exe"

if (-not (Test-Path "$SvcSrc\DeskPresenceService.exe")) { throw "$SvcSrc\DeskPresenceService.exe not found; run build.ps1 first." }
if (-not (Test-Path $DllSrc)) { throw "$DllSrc not found; run build.ps1 first." }

# Stop a running daemon first: its files are in use, and an old task may still point at the repo copy.
Stop-ScheduledTask -TaskName "DeskPresence" -ErrorAction SilentlyContinue
Stop-Process -Name "DeskPresenceService" -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 1200

# Fresh copy each time, so no stale DLL from an older build stays next to the exe.
if (Test-Path $InstallDir) { Remove-Item -Recurse -Force $InstallDir }
New-Item -ItemType Directory -Path $InstallDir | Out-Null
Copy-Item -Recurse -Force "$SvcSrc\*" $InstallDir

# Create (or take over) C:\ProgramData\DeskPresence with owner Administrators and a SYSTEM + Administrators
# ACL and sync the shared secret into it, before LogonUI can load the provider. A folder another account
# prepared beforehand is emptied and recreated (the service prints a warning).
# Exit code 2 means there is no user secret.hex yet (nothing to sync): the install still completes, but auto-unlock
# stays off until --pair / --pair-import (elevated) or the next start of the task copies the key over.
$SystemSecret = Join-Path $env:ProgramData "DeskPresence\secret.hex"
& $svcExe --sync-system-secret
$syncExit = $LASTEXITCODE
if ($syncExit -eq 2) {
    Write-Warning "No secret.hex in $env:USERPROFILE\.config\desk-presence yet. Auto-unlock stays off until you pair: run '& `"$svcExe`" --pair' (or --pair-import) from this Admin PowerShell."
} elseif ($syncExit -ne 0) {
    throw "--sync-system-secret failed with exit code $syncExit"
} elseif (-not (Test-Path -LiteralPath $SystemSecret -PathType Leaf)) {
    throw "--sync-system-secret reported success but $SystemSecret is missing."
}

Copy-Item -Force $DllSrc $DllDst

$clsidKey = "HKLM:\SOFTWARE\Classes\CLSID\$Clsid"
New-Item -Path "$clsidKey\InprocServer32" -Force | Out-Null
Set-ItemProperty -Path $clsidKey -Name "(default)" -Value "DeskPresence Credential Provider"
Set-ItemProperty -Path "$clsidKey\InprocServer32" -Name "(default)" -Value $DllDst
Set-ItemProperty -Path "$clsidKey\InprocServer32" -Name "ThreadingModel" -Value "Apartment"

$cpKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$Clsid"
New-Item -Path $cpKey -Force | Out-Null
Set-ItemProperty -Path $cpKey -Name "(default)" -Value "DeskPresence Credential Provider"

# Install elevated interactive Scheduled Task for DeskPresenceService (runs hidden at logon).
# The task starts the installed exe directly under a headless console host: no PowerShell host stays
# resident for the daemon's lifetime, no console window appears, and no path is parsed by a shell.
$conhost = Join-Path $env:SystemRoot "System32\conhost.exe"
$action = New-ScheduledTaskAction -Execute $conhost -Argument "--headless `"$svcExe`"" -WorkingDirectory $InstallDir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "DeskPresence" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null

Start-ScheduledTask -TaskName "DeskPresence"

Write-Host "Registered DeskPresenceCP.dll, installed the service to $InstallDir and started the \DeskPresence scheduled task."
Write-Host "Windows Hello / PIN / Password remain completely untouched."
Write-Host "Run '& `"$svcExe`" --set-unlock-password' locally once to enable hands-free Windows unlock."
Write-Host "After rebuilding, re-run this script: the task only runs the copy in $InstallDir."
