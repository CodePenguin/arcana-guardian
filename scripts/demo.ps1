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
    [string]$OutputDirectory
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

    # The Windows trust confirmations are native dialogs that Playwright cannot see. On Windows with Edge, a disposable
    # production HTTPS run installs, replaces and removes the exact leaf while a watcher photographs and approves each dialog.
    $destination = ($demoLog | Where-Object { $_ -like 'UX demo output: *' } | Select-Object -Last 1) -replace '^UX demo output: ', ''
    $edgePaths = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe")
    if ($env:OS -eq 'Windows_NT' -and $destination -and ($edgePaths | Where-Object { Test-Path $_ })) {
        $shots = Join-Path $destination 'trust-dialogs'
        $stop = Join-Path ([IO.Path]::GetTempPath()) ('trust-dialogs-stop-' + [guid]::NewGuid().ToString('N'))
        $watcher = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot 'capture-trust-dialogs.ps1'),
            '-OutputDirectory', $shots, '-StopFile', $stop, '-TimeoutSeconds', '900')
        try {
            dotnet run --no-build --project tests/ArcanaGuardian.E2E -- --browser-https msedge
            if ($LASTEXITCODE -ne 0 -and $code -eq 0) { $code = $LASTEXITCODE }
        }
        finally {
            New-Item -ItemType File -Path $stop -Force | Out-Null
            [void]$watcher.WaitForExit(15000)
            Remove-Item $stop -Force -ErrorAction SilentlyContinue
        }

        $images = @(Get-ChildItem $shots -Filter '*.png' -ErrorAction SilentlyContinue | Sort-Object Name)
        $index = Join-Path $destination 'index.html'
        if ($images.Count -gt 0 -and (Test-Path $index)) {
            $figures = ($images | ForEach-Object { "<figure><img src=`"trust-dialogs/$($_.Name)`" alt=`"Windows trust dialog $($_.BaseName)`" style=`"max-width:420px`"><figcaption>$($_.BaseName)</figcaption></figure>" }) -join ''
            $section = "<h2>Windows trust dialogs</h2><p class=`"muted`">Captured from a disposable production HTTPS run: install, replacement install, then the two removals. Each dialog was approved automatically by the capture script.</p><div style=`"display:flex;flex-wrap:wrap;gap:16px`">$figures</div></body>"
            (Get-Content $index -Raw) -replace '</body>', $section | Set-Content $index -NoNewline
        }
    }

    exit $code
}
finally {
    Pop-Location
}
