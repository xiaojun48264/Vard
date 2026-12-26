<#
.SYNOPSIS
    Fast inner-loop development helper for Vard Desktop (Windows PowerShell 5.1+).
.DESCRIPTION
    Avoids double-linking `vard-desktop.exe` + `vard_desktop.dll` during daily UI iteration by
    building only `vard-desktop --lib` (`vard_desktop.dll`) and launching the prebuilt thin
    launcher (`vard-desktop-thin.exe`).

    Commands:
      .\scripts\dev.ps1 check [crate]              Fast type-check without linking (default: vard-desktop)
      .\scripts\dev.ps1 run [app args...]          Single-link DLL + launch via vard-desktop-thin.exe
      .\scripts\dev.ps1 test [filter...]           Run consolidated vard-desktop integration tests
      .\scripts\dev.ps1 ssh-test [filter...]       Run consolidated ssh-core integration tests
      .\scripts\dev.ps1 headless <scene> [args...] Single-link DLL + run a headless scene via thin launcher
      .\scripts\dev.ps1 setup-hooks                Enable version-controlled Git hooks (.githooks/)
#>

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Command = "help",

    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$RestArgs
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

function Resolve-CargoTargetDir {
    if ($env:CARGO_TARGET_DIR) {
        return $env:CARGO_TARGET_DIR
    }
    $metaJson = & cargo metadata --format-version 1 --no-deps
    if ($LASTEXITCODE -eq 0 -and $metaJson) {
        return ($metaJson | ConvertFrom-Json).target_directory
    }
    return (Join-Path $RepoRoot "target")
}

function Invoke-ExeTimed {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][string]$Exe,
        [string[]]$ExeArgs = @()
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    & $Exe @ExeArgs
    $code = $LASTEXITCODE
    $sw.Stop()
    Write-Host ("[{0}] finished in {1:N2}s (exit {2})" -f $Label, $sw.Elapsed.TotalSeconds, $code) -ForegroundColor DarkCyan
    if ($code -ne 0) {
        exit $code
    }
}

function Strip-LeadingDoubleDash {
    param([string[]]$Items)
    if (-not $Items -or $Items.Count -eq 0) {
        return ,@()
    }
    if ($Items[0] -eq "--") {
        if ($Items.Count -gt 1) {
            return ,($Items[1..($Items.Count - 1)])
        }
        return ,@()
    }
    return ,$Items
}

function Ensure-ThinDesktopBuild {
    $targetDir = Resolve-CargoTargetDir
    $debugDir = Join-Path $targetDir "debug"
    $thinExe = Join-Path $debugDir "vard-desktop-thin.exe"

    if (-not (Test-Path $thinExe)) {
        Invoke-ExeTimed -Label "build vard-desktop-thin (one-time)" -Exe "cargo" -ExeArgs @("build", "-p", "vard-desktop-thin")
    }

    Invoke-ExeTimed -Label "build vard-desktop --lib (single DLL link)" -Exe "cargo" -ExeArgs @("build", "-p", "vard-desktop", "--lib")

    return $thinExe
}

switch ($Command.ToLowerInvariant()) {
    "check" {
        $argsClean = Strip-LeadingDoubleDash $RestArgs
        $pkg = if ($argsClean.Count -gt 0) { $argsClean[0] } else { "vard-desktop" }
        $cargoArgs = @("check", "-p", $pkg)
        if ($argsClean.Count -gt 1) {
            $cargoArgs += $argsClean[1..($argsClean.Count - 1)]
        }
        Invoke-ExeTimed -Label "cargo check -p $pkg" -Exe "cargo" -ExeArgs $cargoArgs
    }

    "run" {
        $thinExe = Ensure-ThinDesktopBuild
        $appArgs = Strip-LeadingDoubleDash $RestArgs
        Write-Host ("Launching {0} {1}" -f $thinExe, ($appArgs -join " ")) -ForegroundColor Green
        & $thinExe @appArgs
        exit $LASTEXITCODE
    }

    "headless" {
        $argsClean = Strip-LeadingDoubleDash $RestArgs
        if ($argsClean.Count -lt 1) {
            Write-Error "Usage: .\scripts\dev.ps1 headless <scene> [--size 1120x700 --snap out.png ...]"
            exit 2
        }
        $scene = $argsClean[0]
        $thinArgs = @("--headless-scene", $scene)
        if ($argsClean.Count -gt 1) {
            $thinArgs += $argsClean[1..($argsClean.Count - 1)]
        }
        $thinExe = Ensure-ThinDesktopBuild
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        & $thinExe @thinArgs | Out-Host
        $code = $LASTEXITCODE
        $sw.Stop()
        Write-Host ("[headless scene '{0}'] finished in {1:N2}s (exit {2})" -f $scene, $sw.Elapsed.TotalSeconds, $code) -ForegroundColor DarkCyan
        if ($code -ne 0) {
            exit $code
        }
    }

    "test" {
        $filters = Strip-LeadingDoubleDash $RestArgs
        $cargoArgs = @("test", "-p", "vard-desktop", "--test", "integration")
        if ($filters.Count -gt 0) {
            $cargoArgs += "--"
            $cargoArgs += $filters
        }
        Invoke-ExeTimed -Label "vard-desktop integration tests" -Exe "cargo" -ExeArgs $cargoArgs
    }

    "ssh-test" {
        $filters = Strip-LeadingDoubleDash $RestArgs
        $cargoArgs = @("test", "-p", "ssh-core", "--test", "integration")
        if ($filters.Count -gt 0) {
            $cargoArgs += "--"
            $cargoArgs += $filters
        }
        Invoke-ExeTimed -Label "ssh-core integration tests" -Exe "cargo" -ExeArgs $cargoArgs
    }

    "setup-hooks" {
        & git config core.hooksPath .githooks
        if ($LASTEXITCODE -ne 0) {
            exit $LASTEXITCODE
        }
        Write-Host "Configured git core.hooksPath = .githooks" -ForegroundColor Green
    }

    default {
        Write-Host @"
Vard Fast Dev Helper (scripts/dev.ps1)

Usage:
  .\scripts\dev.ps1 check [crate]               Fast type-check without linking (default: vard-desktop)
  .\scripts\dev.ps1 run [app args...]           Build vard_desktop.dll only and launch via vard-desktop-thin.exe
  .\scripts\dev.ps1 test [filter...]            Run consolidated vard-desktop integration tests
  .\scripts\dev.ps1 ssh-test [filter...]        Run consolidated ssh-core integration tests
  .\scripts\dev.ps1 headless <scene> [args...]  Build DLL and run a headless scene via thin launcher
  .\scripts\dev.ps1 setup-hooks                 Enable version-controlled Git hooks (.githooks/)

Examples:
  .\scripts\dev.ps1 check feature-host-explorer
  .\scripts\dev.ps1 run -- --list-scenes
  .\scripts\dev.ps1 test ui_polish
  .\scripts\dev.ps1 headless split-env-isolation --size 1120x700 --scale 1 --settle --snap H:\cargo-target\Vard\headless-snaps\split.png
"@
    }
}
