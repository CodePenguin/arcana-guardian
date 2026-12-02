<#
.SYNOPSIS
    Runs every Playwright end-to-end scenario and records a demo of each.

.DESCRIPTION
    Builds in this checkout, then replaces this branch's demo in the shared library.
    The main branch uses artifacts\demo\latest. Linked worktrees use their worktree name.
    An explicit OutputDirectory preserves the previous run and must be empty.
#>
[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [switch]$CaptureTrustDialogs,
    [switch]$ApproveTrustDialogs
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$demoArgs = @('--demo')
if (-not [string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $demoArgs += $OutputDirectory
}

Push-Location $repo
try {
    dotnet build tests/ArcanaGuardian.E2E
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    dotnet run --no-build --project tests/ArcanaGuardian.E2E -- @demoArgs | Tee-Object -Variable demoLog
    $code = $LASTEXITCODE

    # Windows trust dialogs are native windows that Playwright cannot see. Off by default; opt in to photograph them.
    # -CaptureTrustDialogs only photographs: a person approves each install and removal after checking its thumbprint.
    # -ApproveTrustDialogs is for unattended disposable runs and approves only dialogs that match this run's process,
    # exact test certificate and operation (see capture-trust-dialogs.ps1). Neither touches machine-wide trust.
    $destination = ($demoLog | Where-Object { $_ -like 'UX demo output: *' } | Select-Object -Last 1) -replace '^UX demo output: ', ''
    $edgePaths = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe")
    if (($CaptureTrustDialogs -or $ApproveTrustDialogs) -and $env:OS -eq 'Windows_NT' -and $destination -and ($edgePaths | Where-Object { Test-Path $_ })) {
        $shots = Join-Path $destination 'trust-dialogs'
        $token = [guid]::NewGuid().ToString('N')
        $stop = Join-Path ([IO.Path]::GetTempPath()) "trust-dialogs-stop-$token"
        $announce = Join-Path ([IO.Path]::GetTempPath()) "trust-dialogs-announce-$token.json"
        $watcherArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot 'capture-trust-dialogs.ps1'),
            '-OutputDirectory', $shots, '-StopFile', $stop, '-TimeoutSeconds', '900')
        if ($ApproveTrustDialogs) { $watcherArgs += @('-Approve', '-AnnounceFile', $announce) }
        $watcher = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList $watcherArgs
        try {
            dotnet run --no-build --project tests/ArcanaGuardian.E2E -- --browser-https msedge --announce $announce
            if ($LASTEXITCODE -ne 0 -and $code -eq 0) { $code = $LASTEXITCODE }
        }
        finally {
            New-Item -ItemType File -Path $stop -Force | Out-Null
            if (-not $watcher.WaitForExit(15000)) { Stop-Process -Id $watcher.Id -Force -ErrorAction SilentlyContinue }
            Remove-Item $stop, $announce -Force -ErrorAction SilentlyContinue
        }

        $images = @(Get-ChildItem $shots -Filter '*.png' -ErrorAction SilentlyContinue | Sort-Object Name)
        $index = Join-Path $destination 'index.html'
        if ($images.Count -gt 0 -and (Test-Path $index)) {
            $figures = ($images | ForEach-Object { "<figure><img src=`"trust-dialogs/$($_.Name)`" alt=`"Windows trust dialog $($_.BaseName)`" style=`"max-width:420px`"><figcaption>$($_.BaseName)</figcaption></figure>" }) -join ''
            $section = "<h2>Windows trust dialogs</h2><p class=`"muted`">Photographed during a disposable production HTTPS run. Whether Windows shows these dialogs varies by session.</p><div style=`"display:flex;flex-wrap:wrap;gap:16px`">$figures</div></body>"
            (Get-Content $index -Raw) -replace '</body>', $section | Set-Content $index -NoNewline
        }
    }

    exit $code
}
finally {
    Pop-Location
}
