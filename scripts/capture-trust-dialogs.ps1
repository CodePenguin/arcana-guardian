<#
.SYNOPSIS
    Photographs the Windows certificate trust dialogs of a disposable browser HTTPS run, and optionally approves the exact expected ones.

.DESCRIPTION
    Default mode only looks. It saves a cropped screenshot of each "Security Warning" and "Root Certificate Store" dialog and
    clicks nothing, so a person approves the trust change after checking the thumbprint, as production requires.

    -Approve is an explicit opt-in for unattended, disposable test runs. It also needs -AnnounceFile, which
    `dotnet run --project tests/ArcanaGuardian.E2E -- --browser-https msedge --announce <file>` writes: the test process id
    and, before each trust operation, the exact operation (install or delete) and SHA-1 it is about to perform. A dialog is
    approved only when all of these hold:
      - it belongs to that exact process,
      - it names arcana-guardian.localhost,
      - its title and text agree on an install ("Security Warning") or a delete ("Root Certificate Store"),
      - its SHA-1 thumbprint and that operation match an announced entry that no earlier dialog has used,
      - and the same facts still hold when the Yes button is invoked.
    Each announced entry is used once, so stale, unexpected and repeated dialogs are left alone. The Yes button is invoked
    through UI Automation, or, when the dialog's Yes button offers no UI Automation pattern, by sending BM_CLICK to that
    button's own window handle after proving it is a Button inside the verified dialog. The dialog is otherwise left for a
    person. Nothing ever moves the mouse or clicks screen coordinates. Every other dialog is left alone. Nothing here changes machine-wide trust or relaxes certificate validation.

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
Add-Type -Namespace Native -Name Button -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr hwnd, uint flags);
[System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)] public static extern int GetClassName(IntPtr hwnd, System.Text.StringBuilder name, int count);
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam);
'@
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
$used = @{}

function Get-Announcement {
    if (-not (Test-Path -LiteralPath $AnnounceFile)) { return $null }
    try {
        $value = Get-Content -LiteralPath $AnnounceFile -Raw | ConvertFrom-Json
        if ($value.pid) { return $value }
    }
    catch { }
    return $null
}

function Get-DialogFacts($window) {
    $body = (@($window.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition) |
        ForEach-Object { $_.Current.Name } | Where-Object { $_ }) -join ' ')
    $operation = $null
    if ($window.Current.Name -eq 'Security Warning' -and $body -match 'install a certificate') { $operation = 'install' }
    elseif ($window.Current.Name -eq 'Root Certificate Store' -and $body -match 'DELETE the following certificate') { $operation = 'delete' }
    $match = [regex]::Match(($body -replace '\s', ''), 'Thumbprint\(sha1\):([0-9A-Fa-f]{40})')
    $thumbprint = $null
    if ($match.Success) { $thumbprint = $match.Groups[1].Value.ToUpperInvariant() }
    [pscustomobject]@{
        Operation  = $operation
        Thumbprint = $thumbprint
        Host       = [bool]($body -match 'arcana-guardian\.localhost')
        ProcessId  = $window.Current.ProcessId
    }
}

try {
    while ((Get-Date) -lt $deadline -and -not ($StopFile -and (Test-Path -LiteralPath $StopFile))) {
        if ($Approve) {
            $announced = Get-Announcement
            if ($announced -and -not (Get-Process -Id $announced.pid -ErrorAction SilentlyContinue)) { break }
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

            $facts = Get-DialogFacts $window
            $announcement = Get-Announcement
            $entry = $null
            if ($announcement -and $facts.Operation -and $facts.Thumbprint) {
                $entry = @($announcement.expected) | Where-Object {
                    $_.op -eq $facts.Operation -and $_.sha1 -eq $facts.Thumbprint -and -not $used.ContainsKey("$($_.op):$($_.sha1)")
                } | Select-Object -First 1
            }

            $problems = @()
            if ($null -eq $announcement) { $problems += 'the disposable run has not announced itself' }
            elseif ($facts.ProcessId -ne [int]$announcement.pid) { $problems += 'it belongs to a different process' }
            if (-not $facts.Operation) { $problems += 'its title and text do not describe an install or a delete' }
            if (-not $facts.Host) { $problems += 'it does not name arcana-guardian.localhost' }
            if ($null -eq $entry) { $problems += 'no unused announced operation matches its thumbprint and operation' }
            if ($problems.Count -gt 0) {
                Write-Warning ("Left '$name' alone: " + ($problems -join '; '))
                continue
            }

            # Revalidate immediately before acting: the same window, still the same dialog about the same certificate.
            Start-Sleep -Milliseconds 150
            $again = $null
            try { $again = Get-DialogFacts $window } catch { }
            $pattern = $null
            if ($null -eq $again -or $window.Current.Name -ne $name -or $window.Current.NativeWindowHandle -ne $handle -or
                $again.ProcessId -ne $facts.ProcessId -or $again.Operation -ne $facts.Operation -or $again.Thumbprint -ne $facts.Thumbprint) {
                Write-Warning "Left '$name' alone: the dialog changed after it was checked."
                continue
            }

            # Invoke the verified Yes button itself, never a screen position: through UI Automation when it offers that, otherwise
            # by sending BM_CLICK to that button's own window handle after proving it is a Button inside the verified dialog.
            if ($yes.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$pattern)) {
                $pattern.Invoke()
            }
            else {
                $button = [IntPtr]$yes.Current.NativeWindowHandle
                $class = New-Object System.Text.StringBuilder 64
                if ($button -ne [IntPtr]::Zero) { [void][Native.Button]::GetClassName($button, $class, 64) }
                $owner = if ($button -ne [IntPtr]::Zero) { [Native.Button]::GetAncestor($button, 2) } else { [IntPtr]::Zero }
                if ($class.ToString() -ne 'Button' -or $owner -ne [IntPtr]$handle) {
                    Write-Warning "Left '$name' for a person: its Yes button is not a verifiable Button of that dialog."
                    continue
                }

                [void][Native.Button]::SendMessage($button, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)
            }

            $used["$($entry.op):$($entry.sha1)"] = $true
            $approved++
            Write-Host "Approved '$name' after verifying process, thumbprint and operation."
        }

        Start-Sleep -Milliseconds 300
    }
}
finally {
    Write-Host "Captured $captured dialog(s); approved $approved."
}
