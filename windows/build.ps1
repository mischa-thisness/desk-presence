param(
    # Optional Authenticode signing: thumbprint of a code-signing certificate in Cert:\CurrentUser\My
    # (or Cert:\LocalMachine\My). Unsigned builds still work; signing is strongly recommended because
    # LogonUI loads DeskPresenceCP.dll as SYSTEM and the logon task runs the service elevated.
    [string]$SignCertThumbprint = "",
    [string]$TimestampServer = ""
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "==> 1) Building DeskPresenceService (.NET 10 WinRT BLE daemon + embedded MCP/REST/SSE)"
dotnet publish "$Root\DeskPresenceService\DeskPresenceService.csproj" `
    -c Release -r win-x64 --no-self-contained `
    -o "$Root\publish\service"
# $ErrorActionPreference does not cover native commands: without this a failed publish left the old binaries
# in publish\service and the build still reported success.
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with exit code $LASTEXITCODE" }

Write-Host "==> 2) Building DeskPresenceCP.dll (C++20 COM Credential Provider)"
New-Item -ItemType Directory -Force -Path "$Root\publish\cp" | Out-Null

$vcvars = $null
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $vswhere) {
    $vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ($vsPath) {
        $candidate = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
        if (Test-Path $candidate) { $vcvars = $candidate }
    }
}
if (-not $vcvars) {
    foreach ($edition in @("Community", "Professional", "Enterprise", "BuildTools")) {
        $candidate = "C:\Program Files\Microsoft Visual Studio\2022\$edition\VC\Auxiliary\Build\vcvars64.bat"
        if (Test-Path $candidate) { $vcvars = $candidate; break }
    }
}
if (-not $vcvars) {
    throw "Could not locate Visual Studio vcvars64.bat. Install Visual Studio 2022 Build Tools with Desktop C++ workload."
}

$cpDir = "$Root\DeskPresenceCP"
$outDll = "$Root\publish\cp\DeskPresenceCP.dll"
# rc compiles the VERSIONINFO resource (DeskPresenceCP.rc) that the linker embeds as the DLL's file version.
$cmd = "`"$vcvars`" && rc /nologo /fo `"$Root\publish\cp\DeskPresenceCP.res`" `"$cpDir\DeskPresenceCP.rc`" && cl /nologo /O2 /MT /W4 /WX /sdl /guard:cf /EHsc /std:c++20 /LD /DUNICODE /D_UNICODE `"$cpDir\DeskPresenceCP.cpp`" /Fe:`"$outDll`" /Fo:`"$Root\publish\cp\DeskPresenceCP.obj`" /link /guard:cf /CETCOMPAT /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /DEF:`"$cpDir\DeskPresenceCP.def`" /IMPLIB:`"$Root\publish\cp\DeskPresenceCP.lib`" `"$Root\publish\cp\DeskPresenceCP.res`" advapi32.lib bcrypt.lib crypt32.lib ole32.lib secur32.lib shlwapi.lib user32.lib"
cmd /c $cmd
if ($LASTEXITCODE -ne 0) { throw "rc.exe/cl.exe failed with exit code $LASTEXITCODE" }

if ($SignCertThumbprint) {
    Write-Host "==> 3) Authenticode-signing the Credential Provider and service binaries"
    $cert = Get-ChildItem -Path Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert |
        Where-Object { $_.Thumbprint -eq $SignCertThumbprint } | Select-Object -First 1
    if (-not $cert) { throw "No code-signing certificate with thumbprint $SignCertThumbprint in CurrentUser\My or LocalMachine\My." }
    $toSign = @("$Root\publish\cp\DeskPresenceCP.dll", "$Root\publish\service\DeskPresenceService.exe", "$Root\publish\service\DeskPresenceService.dll")
    foreach ($file in $toSign) {
        $sigArgs = @{ FilePath = $file; Certificate = $cert; HashAlgorithm = "SHA256" }
        if ($TimestampServer) { $sigArgs.TimestampServer = $TimestampServer }
        $sig = Set-AuthenticodeSignature @sigArgs
        if (-not $sig.SignerCertificate) { throw "Signing $file failed: $($sig.Status) $($sig.StatusMessage)" }
        # A private CA or self-signed certificate signs fine but only verifies once its root is trusted here.
        if ($sig.Status -ne "Valid") { Write-Warning "$file is signed but does not verify on this machine yet: $($sig.StatusMessage)" }
    }
}

Write-Host "==> Build complete:"
Get-Item "$Root\publish\service\DeskPresenceService.exe", "$Root\publish\cp\DeskPresenceCP.dll" | Select-Object FullName, Length
