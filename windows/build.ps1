$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "==> 1) Building DeskPresenceService (.NET 10 WinRT BLE daemon + embedded MCP/REST/SSE)"
dotnet publish "$Root\DeskPresenceService\DeskPresenceService.csproj" `
    -c Release -r win-x64 --no-self-contained `
    -o "$Root\publish\service"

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
$cmd = "`"$vcvars`" && cl /nologo /O2 /MT /EHsc /std:c++20 /LD /DUNICODE /D_UNICODE `"$cpDir\DeskPresenceCP.cpp`" /Fe:`"$outDll`" /Fo:`"$Root\publish\cp\DeskPresenceCP.obj`" /link /DEF:`"$cpDir\DeskPresenceCP.def`" /IMPLIB:`"$Root\publish\cp\DeskPresenceCP.lib`" advapi32.lib bcrypt.lib crypt32.lib ole32.lib secur32.lib shlwapi.lib user32.lib"
cmd /c $cmd
if ($LASTEXITCODE -ne 0) { throw "cl.exe failed with exit code $LASTEXITCODE" }

Write-Host "==> Build complete:"
Get-Item "$Root\publish\service\DeskPresenceService.exe", "$Root\publish\cp\DeskPresenceCP.dll" | Select-Object FullName, Length
