#Requires -RunAsAdministrator
$ErrorActionPreference = "Continue"
$Clsid = "{7B9E4301-7468-6973-6E65-73732E757303}"

Stop-ScheduledTask -TaskName "DeskPresence" -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "DeskPresence" -Confirm:$false -ErrorAction SilentlyContinue
Stop-Process -Name "DeskPresenceService" -Force -ErrorAction SilentlyContinue

Remove-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$Clsid" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path "HKLM:\SOFTWARE\Classes\CLSID\$Clsid" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path "C:\Windows\System32\DeskPresenceCP.dll" -Force -ErrorAction SilentlyContinue
if ($env:ProgramFiles) { Remove-Item -Path (Join-Path $env:ProgramFiles "DeskPresence") -Recurse -Force -ErrorAction SilentlyContinue }
Remove-Item -Path "C:\ProgramData\DeskPresence\cred.dpapi" -Force -ErrorAction SilentlyContinue

Write-Host "DeskPresence Windows service and Credential Provider completely unregistered."
