<#
.SYNOPSIS
    Photographs the Windows certificate trust dialogs of a disposable browser HTTPS run, and optionally approves the exact expected ones.

.DESCRIPTION
    Default mode only looks. It saves a cropped screenshot of each "Security Warning" and "Root Certificate Store" dialog and
    clicks nothing, so a person approves the trust change after checking the thumbprint, as production requires.

    -Approve is an explicit opt-in for unattended, disposable test runs. It also needs -AnnounceFile, written by
    `dotnet run --project tests/ArcanaGuardian.E2E -- --browser-https msedge --announce <file>`, which names the test process
    and its isolated state folder. A dialog is approved only when all of these hold:
      - it belongs to that exact process,
      - its SHA-1 thumbprint equals the SHA-1 of a certificate file in that run's isolated browser-https folder,
      - it names arcana-guardian.localhost,
      - and its operation is the expected one: an install for "Security Warning", a delete for "Root Certificate Store".
    Every other dialog is left alone. Nothing here changes machine-wide trust or relaxes certificate validation.

    The watcher stops at the stop file, at the timeout, when the announced test process has exited, or on Ctrl+C, and always
    releases its resources. Windows PowerShell 5.1 (UI Automation) in an interactive session.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$StopFile,
    [int]$TimeoutSeconds = 600,
    [switch]$Approve,
    [string]$AnnounceFile
)

$ErrorActionPreference = 'Stop'
if ($Approve -and -not $AnnounceFile) {
    throw '-Approve needs -AnnounceFile from the disposable scenario (--announce). Refusing to approve unverified dialogs.'
}

Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing
Add-Type -Namespace Native -Name Dpi -MemberDefinition '[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool SetProcessDPIAware();'
Add-Type -Namespace Native -Name Mouse -MemberDefinition '[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y); [System.Runtime.InteropServices.DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);'
[void][Native.Dpi]::SetProcessDPIAware()
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null

$expected = @{
    'Security Warning'       = 'install a certificate'
    'Root Certificate Store' = 'DELETE the following certificate'
}
$root = [Windows.Automation.AutomationElement]::RootElement
$nameProperty = [Windows.Automation.AutomationElement]::NameProperty
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
$captured = 0
$approved = 0
$seen = @{}
$announced = $null

function Get-Announcement {
    if (-not (Test-Path -LiteralPath $AnnounceFile)) { return $null }
    try {
        $value = Get-Content -LiteralPath $AnnounceFile -Raw | ConvertFrom-Json
        if ($value.pid -and $value.folder -and (Test-Path -LiteralPath (Join-Path $value.folder 'browser-https') -PathType Container)) { return $value }
    }
    catch { }
    return $null
}

function Get-ExpectedThumbprints($announcement) {
    $directory = Join-Path $announcement.folder 'browser-https'
    foreach ($file in Get-ChildItem -LiteralPath $directory -Filter '*.cer' -File -ErrorAction SilentlyContinue) {
        $sha1 = [System.Security.Cryptography.SHA1]::Create()
        try { ([BitConverter]::ToString($sha1.ComputeHash([IO.File]::ReadAllBytes($file.FullName))) -replace '-', '') }
        finally { $sha1.Dispose() }
    }
}

try {
    while ((Get-Date) -lt $deadline -and -not ($StopFile -and (Test-Path -LiteralPath $StopFile))) {
        if ($Approve) {
            if ($null -eq $announced) { $announced = Get-Announcement }
            elseif (-not (Get-Process -Id $announced.pid -ErrorAction SilentlyContinue)) { break }
        }

        foreach ($window in $root.FindAll([Windows.Automation.TreeScope]::Children, [Windows.Automation.Condition]::TrueCondition)) {
            $name = $window.Current.Name
            if (-not $expected.ContainsKey($name)) { continue }
            $handle = $window.Current.NativeWindowHandle
            if ($seen.ContainsKey($handle)) { continue }
            $yes = $window.FindFirst([Windows.Automation.TreeScope]::Descendants,
                (New-Object Windows.Automation.PropertyCondition($nameProperty, 'Yes')))
            if ($null -eq $yes) { continue }
            $seen[$handle] = $true
            Start-Sleep -Milliseconds 400

            $rect = $window.Current.BoundingRectangle
            $bitmap = New-Object System.Drawing.Bitmap([int]$rect.Width, [int]$rect.Height)
            $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
            try {
                $graphics.CopyFromScreen([int]$rect.X, [int]$rect.Y, 0, 0, $bitmap.Size)
                $captured++
                $file = Join-Path $OutputDirectory ('trust-dialog-{0:D2}.png' -f $captured)
                $bitmap.Save($file, [System.Drawing.Imaging.ImageFormat]::Png)
            }
            finally { $graphics.Dispose(); $bitmap.Dispose() }
            Write-Host "Captured '$name' to $file"
            if (-not $Approve) { continue }

            $body = (@($window.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition) | ForEach-Object { $_.Current.Name } | Where-Object { $_ }) -join ' ')
            $compact = $body -replace '\s', ''
            $thumbprints = @(if ($announced) { Get-ExpectedThumbprints $announced })
            $problems = @()
            if ($null -eq $announced) { $problems += 'the disposable run has not announced itself' }
            elseif ($window.Current.ProcessId -ne [int]$announced.pid) { $problems += 'it belongs to a different process' }
            if (-not ($thumbprints | Where-Object { $compact -match [regex]::Escape($_) })) { $problems += 'its thumbprint is not a certificate of this run' }
            if ($body -notmatch 'arcana-guardian\.localhost') { $problems += 'it does not name arcana-guardian.localhost' }
            if ($body -notmatch [regex]::Escape($expected[$name])) { $problems += 'it is not the expected operation' }
            if ($problems.Count -gt 0) {
                Write-Warning ("Left '$name' alone: " + ($problems -join '; '))
                continue
            }

            $pattern = $null
            if ($yes.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$pattern)) {
                $pattern.Invoke()
            }
            else {
                $point = $yes.GetClickablePoint()
                [void][Native.Mouse]::SetCursorPos([int]$point.X, [int]$point.Y)
                [Native.Mouse]::mouse_event(0x2, 0, 0, 0, [UIntPtr]::Zero)
                [Native.Mouse]::mouse_event(0x4, 0, 0, 0, [UIntPtr]::Zero)
            }

            $approved++
            Write-Host "Approved '$name' after verifying process, thumbprint and operation."
        }

        Start-Sleep -Milliseconds 300
    }
}
finally {
    Write-Host "Captured $captured dialog(s); approved $approved."
}
