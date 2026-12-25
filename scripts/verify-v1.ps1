<#
.SYNOPSIS
    One-click Vard Desktop v1 verification & release-quick thin-shell headless acceptance gate.
.DESCRIPTION
    Executes:
      1. Static architecture boundary checks (15 crates, no apps/web, Tier-2 zero horizontal deps,
         vt-core zero russh deps, zero UI-thread blocking_send/blocking_recv/block_on)
      2. cargo fmt --all -- --check
      3. cargo check --workspace --all-targets
      4. cargo clippy --workspace --all-targets -- -D warnings
      5. cargo test --workspace
      6. cargo build --profile release-quick -p vard-desktop -p vard-desktop-thin
      7. release-quick vard-desktop-thin.exe -> vard_desktop.dll headless --snap/--tree/--script run
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

function Invoke-Step {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Action
    )
    Write-Host ""
    Write-Host "=== $Name ===" -ForegroundColor Cyan
    & $Action
    if ($LASTEXITCODE -ne 0) {
        throw "Step failed ($LASTEXITCODE): $Name"
    }
}

# 1. Static boundary checks (independent shell check + Rust seam suite)
Invoke-Step "1/7 Static Architecture Boundary Checks" {
    if (Test-Path (Join-Path $RepoRoot "apps\web")) {
        throw "Red Line violation: apps/web/ must not exist in Vard Desktop v1"
    }

    $rootToml = Get-Content (Join-Path $RepoRoot "Cargo.toml") -Raw
    $membersMatch = [regex]::Match($rootToml, '(?s)members\s*=\s*\[(.*?)\]')
    if (-not $membersMatch.Success) {
        throw "Could not parse workspace members from Cargo.toml"
    }
    $members = [regex]::Matches($membersMatch.Groups[1].Value, '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value }
    if ($members.Count -ne 15) {
        throw "Expected exactly 15 workspace crates in v1, found $($members.Count): $($members -join ', ')"
    }
    Write-Host "  [OK] Workspace has exact 15 crates and no apps/web/"

    $features = @(
        "feature-host-explorer",
        "feature-metrics-bar",
        "feature-port-forward",
        "feature-sftp-browser",
        "feature-snippets",
        "feature-terminal-surface"
    )
    foreach ($feat in $features) {
        $manifest = Get-Content (Join-Path $RepoRoot "features\$feat\Cargo.toml") -Raw
        foreach ($other in $features) {
            if ($manifest -match "(?m)^\s*$other\s*=") {
                throw "Red Line #1 violation: $feat depends horizontally on $other"
            }
        }
    }
    Write-Host "  [OK] Tier-2 features/* have zero horizontal Cargo dependencies"

    $vtTree = & cargo tree -p vt-core --prefix none
    if ($LASTEXITCODE -ne 0) {
        throw "cargo tree -p vt-core failed"
    }
    if ($vtTree -match "russh") {
        throw "Red Line #4 violation: vt-core depends directly or transitively on russh"
    }
    Write-Host "  [OK] vt-core has zero direct or transitive russh dependencies"

    $uiDirs = @(
        "apps\desktop\src",
        "crates\app-kernel\src",
        "crates\app-kit\src",
        "features\feature-host-explorer\src",
        "features\feature-metrics-bar\src",
        "features\feature-port-forward\src",
        "features\feature-sftp-browser\src",
        "features\feature-snippets\src",
        "features\feature-terminal-surface\src"
    )
    foreach ($relDir in $uiDirs) {
        $fullDir = Join-Path $RepoRoot $relDir
        Get-ChildItem -Path $fullDir -Recurse -Filter "*.rs" | ForEach-Object {
            $raw = Get-Content $_.FullName -Raw
            $prod = ($raw -split '#\[cfg\(test\)\]')[0]
            $lines = $prod -split "`r?`n" | ForEach-Object { ($_ -split '//')[0] }
            $code = $lines -join "`n"
            foreach ($bad in @("blocking_send(", "blocking_recv(", ".block_on(")) {
                if ($code.Contains($bad)) {
                    throw "Red Line #4 violation: $($_.FullName) contains forbidden UI-thread call '$bad'"
                }
            }
        }
    }
    Write-Host "  [OK] UI thread sources contain zero blocking_send / blocking_recv / block_on calls"
    $global:LASTEXITCODE = 0
}

# 2. Formatting
Invoke-Step "2/7 cargo fmt --all -- --check" {
    & cargo fmt --all -- --check
}

# 3. Check
Invoke-Step "3/7 cargo check --workspace --all-targets" {
    & cargo check --workspace --all-targets
}

# 4. Clippy
Invoke-Step "4/7 cargo clippy --workspace --all-targets -- -D warnings" {
    & cargo clippy --workspace --all-targets -- -D warnings
}

# 5. Full Workspace Test Suite
Invoke-Step "5/7 cargo test --workspace" {
    & cargo test --workspace
}

# 6. release-quick Thin-Shell + Main Desktop DLL Build
Invoke-Step "6/7 cargo build --profile release-quick -p vard-desktop -p vard-desktop-thin" {
    & cargo build --profile release-quick -p vard-desktop -p vard-desktop-thin
}

# 7. Thin-Shell Headless --snap / --tree / --script Acceptance Run
Invoke-Step "7/7 Thin-Shell (release-quick) Headless Acceptance Suite" {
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
    $profileDir = Join-Path $targetDir "release-quick"
    $thinExe = Join-Path $profileDir "vard-desktop-thin.exe"
    $desktopDll = Join-Path $profileDir "vard_desktop.dll"

    if (-not (Test-Path $thinExe)) { throw "Missing thin launcher EXE at $thinExe" }
    if (-not (Test-Path $desktopDll)) { throw "Missing desktop DLL at $desktopDll" }

    $exeSize = (Get-Item $thinExe).Length
    $dllSize = (Get-Item $desktopDll).Length
    Write-Host ("  vard-desktop-thin.exe : {0:N0} bytes ({1:N2} KiB)" -f $exeSize, ($exeSize / 1KB))
    Write-Host ("  vard_desktop.dll      : {0:N0} bytes ({1:N2} MiB)" -f $dllSize, ($dllSize / 1MB))

    $scenesOut = & $thinExe --list-scenes | ForEach-Object { $_ }
    if ($LASTEXITCODE -ne 0) { throw "vard-desktop-thin --list-scenes failed" }
    Write-Host "  Registered scenes:"
    $scenesOut | ForEach-Object { Write-Host "    $_" }

    $snapDir = Join-Path $targetDir "headless-snaps\thin-release-quick"
    New-Item -ItemType Directory -Force -Path $snapDir | Out-Null

    $cases = @(
        @{ Scene = "split-env-isolation";       Script = "01-split-env-isolation.script";        At = "mark:focused_prod";                      Png = "01-split-env-isolation.png" },
        @{ Scene = "cmdk-quick-connect";        Script = "02-cmdk-quick-connect.script";         At = "mark:filtered_prod_jump";                Png = "02-cmdk-quick-connect.png" },
        @{ Scene = "sftp-diff-preview";         Script = "03a-sftp-diff-preview.script";         At = "mark:diff_split";                        Png = "03a-sftp-diff-preview.png" },
        @{ Scene = "sftp-diff-conflict";        Script = "03b-sftp-diff-conflict.script";        At = "mark:conflict_split";                    Png = "03b-sftp-diff-conflict.png" },
        @{ Scene = "auth-host-key-tofu";        Script = "04a-auth-host-key-tofu.script";        At = "mark:tofu_open";                         Png = "04a-auth-host-key-tofu.png" },
        @{ Scene = "auth-host-key-mismatch";    Script = "04b-auth-host-key-mismatch.script";    At = "mark:mismatch_open";                     Png = "04b-auth-host-key-mismatch.png" },
        @{ Scene = "danger-guard-primary-enter";Script = "04c-danger-guard-primary-enter.script";At = "mark:still_blocked_after_double_enter";  Png = "04c-danger-guard-primary-enter.png" },
        @{ Scene = "danger-guard-tmux-paste";   Script = "04d-danger-guard-tmux-paste.script";   At = "mark:blocked_tmux_paste";                Png = "04d-danger-guard-tmux-paste.png" },
        @{ Scene = "danger-guard-broadcast";    Script = "04e-danger-guard-broadcast.script";    At = "mark:still_blocked_after_enter";         Png = "04e-danger-guard-broadcast.png" },
        @{ Scene = "reconnecting-banner";       Script = "05-reconnecting-banner.script";        At = "mark:reconnecting_banner";               Png = "05-reconnecting-banner.png" }
    )

    foreach ($c in $cases) {
        $scriptPath = Join-Path $RepoRoot ("tests\headless-scripts\" + $c.Script)
        $pngPath = Join-Path $snapDir $c.Png
        $treePath = Join-Path $snapDir ($c.Scene + ".tree.json")

        & $thinExe `
            --headless-scene $c.Scene `
            --size 1120x700 `
            --scale 1 `
            --settle `
            --script $scriptPath `
            --at $c.At `
            --snap $pngPath `
            --tree $treePath | Out-Host
        if ($LASTEXITCODE -ne 0) {
            throw "Thin-shell headless acceptance failed for scene '$($c.Scene)'"
        }
        $bytes = [System.IO.File]::ReadAllBytes($pngPath)
        if ($bytes.Length -lt 2048 -or $bytes[0] -ne 0x89 -or $bytes[1] -ne 0x50 -or $bytes[2] -ne 0x4E -or $bytes[3] -ne 0x47) {
            throw "Invalid PNG produced for scene '$($c.Scene)' at $pngPath"
        }
        Write-Host ("  [OK] {0,-28} -> {1} ({2:N0} bytes)" -f $c.Scene, $c.Png, $bytes.Length)
    }
    $global:LASTEXITCODE = 0
}

Write-Host ""
Write-Host "ALL VARD DESKTOP V1 VERIFICATION GATES PASSED." -ForegroundColor Green
