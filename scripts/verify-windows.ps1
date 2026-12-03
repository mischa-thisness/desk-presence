#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
# register-cp.ps1 (step 2) installs the service here; the checks below run that installed copy.
$SvcExe = Join-Path $env:ProgramFiles "DeskPresence\DeskPresenceService.exe"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " DeskPresence — Windows 11 Build & Live Verify" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

Write-Host "`n[1/6] Building DeskPresenceService.exe + DeskPresenceCP.dll (V2)..." -ForegroundColor Yellow
& (Join-Path $Root "windows\build.ps1")

Write-Host "`n[2/6] Registering DeskPresenceCP.dll (V2) & restarting \DeskPresence task..." -ForegroundColor Yellow
& (Join-Path $Root "windows\register-cp.ps1")
Start-Sleep -Seconds 2

Write-Host "`n[3/6] Running non-destructive self-tests (protocol, config, Win32PowerMonitor, CoreAudio)..." -ForegroundColor Yellow
& $SvcExe --self-test
if ($LASTEXITCODE -ne 0) { throw "Windows --self-test failed!" }

Write-Host "`n[4/6] Running live diagnostics (CP V2 registration, DPAPI, SID, BLE, cp.log)..." -ForegroundColor Yellow
& $SvcExe --diagnose
if ($LASTEXITCODE -ne 0) { throw "--diagnose failed with exit code $LASTEXITCODE" }

Write-Host "`n[5/6] Testing Sleep Toggle Mode (mute + display off -> unmute + display wake)..." -ForegroundColor Yellow
Write-Host "      Entering Sleep Mode for 4 seconds..."
& $SvcExe --sleep-on
if ($LASTEXITCODE -ne 0) { throw "--sleep-on failed with exit code $LASTEXITCODE" }
Start-Sleep -Seconds 4
(& $SvcExe --status | ConvertFrom-Json) | Select-Object sleep_mode, audio_muted, displays_asleep, last_event | Format-List
Write-Host "      Exiting Sleep Mode (unmuting & waking displays)..."
& $SvcExe --sleep-off
if ($LASTEXITCODE -ne 0) { throw "--sleep-off failed with exit code $LASTEXITCODE" }
Start-Sleep -Seconds 2
(& $SvcExe --status | ConvertFrom-Json) | Select-Object sleep_mode, audio_muted, displays_asleep, last_event | Format-List

Write-Host "`n[6/6] Testing Hands-Free Lock -> Display Sleep -> Wake -> V2 Auto-Unlock..." -ForegroundColor Yellow
Write-Host "      Hands off keyboard/mouse for ~10 seconds!"
& $SvcExe --test-unlock
if ($LASTEXITCODE -ne 0) {
    Write-Host "`nNOTE: If DPAPI cred had no SID or failed Logon, run once:" -ForegroundColor Red
    Write-Host "  & `"$SvcExe`" --set-unlock-password" -ForegroundColor White
    exit $LASTEXITCODE
}

Write-Host "`n============================================================" -ForegroundColor Green
Write-Host " ALL WINDOWS VERIFICATION CHECKS PASSED!" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
