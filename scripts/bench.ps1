<#
.SYNOPSIS
    Reproducible startup, RSS memory, and 500k-line backpressure benchmark harness for Vard on Windows.
.DESCRIPTION
    Measures and outputs structured JSON + console table metrics for:
      1. Cold startup time to first rendered headless PNG frame (N runs)
      2. Idle Peak RSS (launch canvas & 4 active multiplexed Panes)
      3. High-throughput 500,000-line ANSI log flood over the 64 x 16 KiB bounded channel:
         throughput (lines/s, MiB/s), UI snapshot read latency (p50/p95/max us), and Peak RSS ceiling
#>

[CmdletBinding()]
param(
    [ValidateSet("release-quick", "release", "debug")]
    [string]$Profile = "release-quick",
    [int]$StartupRuns = 5,
    [string]$JsonOut = "",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

if (-not $SkipBuild) {
    Write-Host "Building vard-desktop and vard-desktop-thin (profile=$Profile)..." -ForegroundColor Cyan
    if ($Profile -eq "debug") {
        & cargo build -p vard-desktop -p vard-desktop-thin
    } elseif ($Profile -eq "release") {
        & cargo build --release -p vard-desktop -p vard-desktop-thin
    } else {
        & cargo build --profile $Profile -p vard-desktop -p vard-desktop-thin
    }
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build failed ($LASTEXITCODE)"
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
if (-not (Test-Path $thinExe)) {
    throw "Missing thin launcher binary at $thinExe"
}

$benchDir = Join-Path $targetDir "bench"
New-Item -ItemType Directory -Force -Path $benchDir | Out-Null

function Invoke-MeasuredProcess {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$ArgumentList
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = ($ArgumentList | ForEach-Object {
        if ($_ -match '\s') { '"' + $_ + '"' } else { $_ }
    }) -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    [void]$proc.Start()
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()

    $peakBytes = [int64]0
    while (-not $proc.HasExited) {
        try {
            $proc.Refresh()
            if ($proc.PeakWorkingSet64 -gt $peakBytes) {
                $peakBytes = $proc.PeakWorkingSet64
            }
            if ($proc.WorkingSet64 -gt $peakBytes) {
                $peakBytes = $proc.WorkingSet64
            }
        } catch {
            # Process exited between check and refresh.
        }
        Start-Sleep -Milliseconds 10
    }
    $proc.WaitForExit()
    $sw.Stop()

    try {
        $proc.Refresh()
        if ($proc.PeakWorkingSet64 -gt $peakBytes) {
            $peakBytes = $proc.PeakWorkingSet64
        }
    } catch {}

    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    $exitCode = $proc.ExitCode
    $proc.Dispose()

    if ($exitCode -ne 0) {
        throw "Benchmark command failed (exit=$exitCode): $FilePath $($psi.Arguments)`nstderr: $stderr"
    }

    return [PSCustomObject]@{
        ElapsedMs   = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
        PeakRssMiB  = [math]::Round($peakBytes / 1MB, 2)
        Stdout      = $stdout.Trim()
        Stderr      = $stderr.Trim()
    }
}

function Get-Percentile {
    param([double[]]$Values, [double]$P)
    $sorted = $Values | Sort-Object
    if ($sorted.Count -eq 0) { return 0.0 }
    $idx = [int][math]::Round(($sorted.Count - 1) * $P)
    return [math]::Round($sorted[[math]::Min($idx, $sorted.Count - 1)], 2)
}

Write-Host ""
Write-Host "=== 1/3 Cold Startup to First Rendered Frame ($StartupRuns runs) ===" -ForegroundColor Cyan
$startupTimes = @()
$startupPeakRss = @()
for ($i = 1; $i -le $StartupRuns; $i++) {
    $snapPath = Join-Path $benchDir "startup-run-$i.png"
    if (Test-Path $snapPath) { Remove-Item -Force $snapPath }
    $res = Invoke-MeasuredProcess -FilePath $thinExe -ArgumentList @(
        "--headless-scene", "design-launch",
        "--size", "1140x740",
        "--scale", "1",
        "--snap", $snapPath
    )
    if (-not (Test-Path $snapPath) -or (Get-Item $snapPath).Length -lt 2048) {
        throw "Invalid startup PNG produced at $snapPath"
    }
    $startupTimes += $res.ElapsedMs
    $startupPeakRss += $res.PeakRssMiB
    Write-Host ("  run {0}/{1}: {2,7:N2} ms  (peak RSS {3,6:N2} MiB)" -f $i, $StartupRuns, $res.ElapsedMs, $res.PeakRssMiB)
}

Write-Host ""
Write-Host "=== 2/3 Idle RSS Memory (Launch Canvas & 4 Active Multiplexed Panes) ===" -ForegroundColor Cyan
$launchRes = Invoke-MeasuredProcess -FilePath $thinExe -ArgumentList @("--bench", "launch")
$launchJson = $launchRes.Stdout | ConvertFrom-Json
Write-Host ("  launch canvas : first_frame={0:N2} ms, peak RSS={1:N2} MiB" -f $launchJson.first_frame_ms, $launchRes.PeakRssMiB)

$panes4Res = Invoke-MeasuredProcess -FilePath $thinExe -ArgumentList @("--bench", "panes4")
$panes4Json = $panes4Res.Stdout | ConvertFrom-Json
Write-Host ("  4 active panes: setup+render={0:N2} ms, panes={1}, peak RSS={2:N2} MiB" -f $panes4Json.setup_and_render_ms, $panes4Json.panes, $panes4Res.PeakRssMiB)

Write-Host ""
Write-Host "=== 3/3 High-Throughput 500,000-Line Log Flood (64 x 16 KiB Backpressure) ===" -ForegroundColor Cyan
$floodRes = Invoke-MeasuredProcess -FilePath $thinExe -ArgumentList @("--bench", "flood")
$floodJson = $floodRes.Stdout | ConvertFrom-Json
Write-Host ("  lines         : {0:N0} ({1:N2} MiB)" -f $floodJson.lines, $floodJson.total_mib)
Write-Host ("  throughput    : {0:N0} lines/s ({1:N2} MiB/s) in {2:N2} ms" -f $floodJson.lines_per_sec, $floodJson.mib_per_sec, $floodJson.elapsed_ms)
Write-Host ("  UI snap read  : p50={0:N1} us, p95={1:N1} us, max={2:N1} us ({3} frames)" -f $floodJson.snapshot_read_p50_us, $floodJson.snapshot_read_p95_us, $floodJson.snapshot_read_max_us, $floodJson.frames_sampled)
Write-Host ("  backpressure  : channel_cap={0}, yields={1:N0}, peak RSS={2:N2} MiB" -f $floodJson.channel_capacity, $floodJson.backpressure_yields, $floodRes.PeakRssMiB)

$summary = [ordered]@{
    timestamp_utc = (Get-Date).ToUniversalTime().ToString("o")
    platform      = "windows-x86_64"
    profile       = $Profile
    startup_first_frame = [ordered]@{
        runs       = $StartupRuns
        min_ms     = [math]::Round(($startupTimes | Measure-Object -Minimum).Minimum, 2)
        median_ms  = Get-Percentile -Values $startupTimes -P 0.50
        p95_ms     = Get-Percentile -Values $startupTimes -P 0.95
        peak_rss_mib = [math]::Round(($startupPeakRss | Measure-Object -Maximum).Maximum, 2)
    }
    idle_memory = [ordered]@{
        launch_canvas_peak_rss_mib = $launchRes.PeakRssMiB
        launch_first_frame_ms      = $launchJson.first_frame_ms
        panes4_peak_rss_mib        = $panes4Res.PeakRssMiB
        panes4_setup_render_ms     = $panes4Json.setup_and_render_ms
        panes4_count               = $panes4Json.panes
    }
    log_flood_500k = [ordered]@{
        lines                = $floodJson.lines
        total_mib            = $floodJson.total_mib
        elapsed_ms           = $floodJson.elapsed_ms
        lines_per_sec        = $floodJson.lines_per_sec
        mib_per_sec          = $floodJson.mib_per_sec
        channel_capacity     = $floodJson.channel_capacity
        backpressure_yields  = $floodJson.backpressure_yields
        frames_sampled       = $floodJson.frames_sampled
        snapshot_read_p50_us = $floodJson.snapshot_read_p50_us
        snapshot_read_p95_us = $floodJson.snapshot_read_p95_us
        snapshot_read_max_us = $floodJson.snapshot_read_max_us
        peak_rss_mib         = $floodRes.PeakRssMiB
    }
}

$outFile = if ($JsonOut) { $JsonOut } else { Join-Path $benchDir "vard-bench-results.json" }
$summary | ConvertTo-Json -Depth 5 | Set-Content -Path $outFile -Encoding UTF8
Write-Host ""
Write-Host "Benchmark JSON written to: $outFile" -ForegroundColor Green
