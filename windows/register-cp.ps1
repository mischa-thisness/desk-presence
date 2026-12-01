#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$DllSrc = "$Root\publish\cp\DeskPresenceCP.dll"
$DllDst = "C:\Windows\System32\DeskPresenceCP.dll"
$Clsid = "{7B9E4301-7468-6973-6E65-73732E757303}"

Copy-Item -Force $DllSrc $DllDst

$clsidKey = "HKLM:\SOFTWARE\Classes\CLSID\$Clsid"
New-Item -Path "$clsidKey\InprocServer32" -Force | Out-Null
Set-ItemProperty -Path $clsidKey -Name "(default)" -Value "DeskPresence Credential Provider"
Set-ItemProperty -Path "$clsidKey\InprocServer32" -Name "(default)" -Value $DllDst
Set-ItemProperty -Path "$clsidKey\InprocServer32" -Name "ThreadingModel" -Value "Apartment"

$cpKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$Clsid"
New-Item -Path $cpKey -Force | Out-Null
Set-ItemProperty -Path $cpKey -Name "(default)" -Value "DeskPresence Credential Provider"

# Sync shared secret into C:\ProgramData\DeskPresence (SYSTEM + Administrators ACL)
& "$Root\publish\service\DeskPresenceService.exe" --sync-system-secret

# Install elevated interactive Scheduled Task for DeskPresenceService (runs hidden at logon)
$svcExe = "$Root\publish\service\DeskPresenceService.exe"
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -Command `"& '$svcExe'`""
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "DeskPresence" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null

Stop-ScheduledTask -TaskName "DeskPresence" -ErrorAction SilentlyContinue
Stop-Process -Name "DeskPresenceService" -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 1200
Start-ScheduledTask -TaskName "DeskPresence"

Write-Host "Registered DeskPresenceCP.dll and started \DeskPresence scheduled task."
Write-Host "Windows Hello / PIN / Password remain completely untouched."
Write-Host "Run '& `"$svcExe`" --set-unlock-password' locally once to enable hands-free Windows unlock."
