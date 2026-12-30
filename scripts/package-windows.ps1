<#
.SYNOPSIS
    Packages Vard Desktop for Windows (x86_64) as a portable thin-launcher .zip, thin-runtime update .zip, and optional NSIS installer.
.DESCRIPTION
    Builds `vard-desktop` (`vard_desktop.dll`) and `vard-desktop-thin` (`vard-desktop-thin.exe`),
    verifies GUI subsystem (`IMAGE_SUBSYSTEM_WINDOWS_GUI = 2`) and runtime DLL presence, creates
    `dist/vard-<version>-windows-x86_64.zip` and `dist/vard-<version>-windows-x86_64-runtime.zip`,
    optionally compiles an NSIS installer when `makensis` is installed, and writes `dist/SHA256SUMS.txt`.
#>

[CmdletBinding()]
param(
    [string]$Version = "",
    [ValidateSet("release", "release-quick")]
    [string]$Profile = "release",
    [string]$OutDir = "dist",
    [switch]$SkipBuild,
    [switch]$SkipInstaller
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

if (-not $Version) {
    $rootToml = Get-Content (Join-Path $RepoRoot "Cargo.toml") -Raw
    $verMatch = [regex]::Match($rootToml, '(?m)^version\s*=\s*"([^"]+)"')
    $Version = if ($verMatch.Success) { $verMatch.Groups[1].Value } else { "0.1.0" }
}
$Version = $Version.TrimStart("v")

if (-not $SkipBuild) {
    Write-Host "Building vard-desktop and vard-desktop-thin (profile=$Profile)..." -ForegroundColor Cyan
    if ($Profile -eq "release") {
        & cargo build --release -p vard-desktop -p vard-desktop-thin
    } else {
        & cargo build --profile $Profile -p vard-desktop -p vard-desktop-thin
    }
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build failed with exit code $LASTEXITCODE"
    }
}

$targetDir = if ($env:CARGO_TARGET_DIR) {
    $env:CARGO_TARGET_DIR
} else {
    $metaJson = & cargo metadata --format-version 1 --no-deps
    if ($LASTEXITCODE -eq 0 -and $metaJson) {
        ($metaJson | ConvertFrom-Json).target_directory
    } else {
        Join-Path $RepoRoot "target"
    }
}

$profileDir = Join-Path $targetDir $Profile
$thinExe = Join-Path $profileDir "vard-desktop-thin.exe"
$desktopDll = Join-Path $profileDir "vard_desktop.dll"
$ghosttyDll = Join-Path $profileDir "ghostty-vt.dll"

foreach ($req in @($thinExe, $desktopDll, $ghosttyDll)) {
    if (-not (Test-Path $req)) {
        throw "Required build artifact missing: $req"
    }
}

# Verify PE subsystem == 2 (IMAGE_SUBSYSTEM_WINDOWS_GUI) so launching never opens a console window.
$peBytes = [System.IO.File]::ReadAllBytes($thinExe)
$peOffset = [System.BitConverter]::ToInt32($peBytes, 0x3C)
$optHeaderOffset = $peOffset + 24
$subsystem = [System.BitConverter]::ToUInt16($peBytes, $optHeaderOffset + 68)
if ($subsystem -ne 2) {
    throw "Expected IMAGE_SUBSYSTEM_WINDOWS_GUI (2) on $thinExe, got $subsystem"
}
Write-Host "  [OK] Verified windows_subsystem = `"windows`" (PE subsystem=$subsystem) on vard-desktop-thin.exe" -ForegroundColor Green

$outRoot = if ([System.IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $RepoRoot $OutDir }
New-Item -ItemType Directory -Force -Path $outRoot | Out-Null

$bundleName = "vard-$Version-windows-x86_64"
$stageDir = Join-Path $outRoot $bundleName
if (Test-Path $stageDir) {
    Remove-Item -Recurse -Force $stageDir
}
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

Copy-Item $thinExe (Join-Path $stageDir "vard-desktop-thin.exe")
Copy-Item $desktopDll (Join-Path $stageDir "vard_desktop.dll")
Copy-Item $ghosttyDll (Join-Path $stageDir "ghostty-vt.dll")
Copy-Item (Join-Path $RepoRoot "LICENSE") (Join-Path $stageDir "LICENSE")
Copy-Item (Join-Path $RepoRoot "README.md") (Join-Path $stageDir "README.md")

# Smoke-test staged thin launcher directly from the staged bundle directory.
& (Join-Path $stageDir "vard-desktop-thin.exe") --list-scenes | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Staged vard-desktop-thin.exe --list-scenes failed ($LASTEXITCODE)"
}
Write-Host "  [OK] Staged vard-desktop-thin.exe dynamically loaded vard_desktop.dll" -ForegroundColor Green

$zipPath = Join-Path $outRoot "$bundleName.zip"
if (Test-Path $zipPath) {
    Remove-Item -Force $zipPath
}
Compress-Archive -Path $stageDir -DestinationPath $zipPath -CompressionLevel Optimal
Write-Host ("  [OK] Created portable archive: {0} ({1:N2} MiB)" -f $zipPath, ((Get-Item $zipPath).Length / 1MB)) -ForegroundColor Green

$runtimeStageDir = Join-Path $outRoot "$bundleName-runtime-stage"
if (Test-Path $runtimeStageDir) {
    Remove-Item -Recurse -Force $runtimeStageDir
}
New-Item -ItemType Directory -Force -Path $runtimeStageDir | Out-Null
Copy-Item $desktopDll (Join-Path $runtimeStageDir "vard_desktop.dll")
Copy-Item $ghosttyDll (Join-Path $runtimeStageDir "ghostty-vt.dll")

$runtimeZipPath = Join-Path $outRoot "$bundleName-runtime.zip"
if (Test-Path $runtimeZipPath) {
    Remove-Item -Force $runtimeZipPath
}
Compress-Archive -Path (Join-Path $runtimeStageDir "*") -DestinationPath $runtimeZipPath -CompressionLevel Optimal
Remove-Item -Recurse -Force $runtimeStageDir
Write-Host ("  [OK] Created thin-runtime update payload: {0} ({1:N2} MiB)" -f $runtimeZipPath, ((Get-Item $runtimeZipPath).Length / 1MB)) -ForegroundColor Green

$artifacts = @($zipPath, $runtimeZipPath)

if (-not $SkipInstaller) {
    $makensis = Get-Command makensis -ErrorAction SilentlyContinue
    if (-not $makensis) {
        foreach ($candidate in @("C:\Program Files (x86)\NSIS\makensis.exe", "C:\Program Files\NSIS\makensis.exe")) {
            if (Test-Path $candidate) {
                $makensis = Get-Command $candidate -ErrorAction SilentlyContinue
                break
            }
        }
    }
    if ($makensis) {
        $setupExe = Join-Path $outRoot "$bundleName-setup.exe"
        $icoPath = Join-Path $RepoRoot "assets\brand\vard.ico"
        $nsiPath = Join-Path $outRoot "$bundleName.nsi"
        $nsiContent = @"
!include "MUI2.nsh"
Name "Vard $Version"
OutFile "$setupExe"
InstallDir "`$LOCALAPPDATA\Programs\Vard"
RequestExecutionLevel user
!define MUI_ICON "$icoPath"
!define MUI_UNICON "$icoPath"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "SimpChinese"

Section "Vard Desktop" SecMain
  SetOutPath "`$INSTDIR"
  File "$stageDir\vard-desktop-thin.exe"
  File "$stageDir\vard_desktop.dll"
  File "$stageDir\ghostty-vt.dll"
  File "$stageDir\LICENSE"
  File "$stageDir\README.md"
  CreateDirectory "`$SMPROGRAMS\Vard"
  CreateShortcut "`$SMPROGRAMS\Vard\Vard.lnk" "`$INSTDIR\vard-desktop-thin.exe" "" "`$INSTDIR\vard-desktop-thin.exe" 0
  CreateShortcut "`$DESKTOP\Vard.lnk" "`$INSTDIR\vard-desktop-thin.exe" "" "`$INSTDIR\vard-desktop-thin.exe" 0
  WriteUninstaller "`$INSTDIR\Uninstall.exe"
SectionEnd

Section "Uninstall"
  Delete "`$DESKTOP\Vard.lnk"
  Delete "`$SMPROGRAMS\Vard\Vard.lnk"
  RMDir "`$SMPROGRAMS\Vard"
  Delete "`$INSTDIR\vard-desktop-thin.exe"
  Delete "`$INSTDIR\vard_desktop.dll"
  Delete "`$INSTDIR\ghostty-vt.dll"
  Delete "`$INSTDIR\LICENSE"
  Delete "`$INSTDIR\README.md"
  Delete "`$INSTDIR\Uninstall.exe"
  RMDir "`$INSTDIR"
SectionEnd
"@
        Set-Content -Path $nsiPath -Value $nsiContent -Encoding UTF8
        & $makensis.Source $nsiPath | Out-Host
        if ($LASTEXITCODE -ne 0) {
            throw "makensis failed with exit code $LASTEXITCODE"
        }
        Remove-Item -Force $nsiPath
        $artifacts += $setupExe
        Write-Host ("  [OK] Created NSIS installer: {0} ({1:N2} MiB)" -f $setupExe, ((Get-Item $setupExe).Length / 1MB)) -ForegroundColor Green
    } else {
        Write-Host "  [INFO] makensis not installed; skipped NSIS installer (portable .zip created)." -ForegroundColor Yellow
    }
}

$sumsPath = Join-Path $outRoot "SHA256SUMS.txt"
$sumLines = foreach ($file in $artifacts) {
    $hash = (Get-FileHash -Path $file -Algorithm SHA256).Hash.ToLowerInvariant()
    $name = [System.IO.Path]::GetFileName($file)
    "$hash  $name"
}
Set-Content -Path $sumsPath -Value $sumLines -Encoding ASCII
Write-Host "  [OK] Wrote checksums: $sumsPath" -ForegroundColor Green
Remove-Item -Recurse -Force $stageDir
