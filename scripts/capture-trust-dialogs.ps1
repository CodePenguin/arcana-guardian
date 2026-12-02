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
      - its SHA-1 thumbprint and that operation match an entry in the announcement of the lifecycle command running now, which
        the scenario withdraws when that command returns, and that no earlier dialog has used,
      - and, re-read immediately before the button is invoked, the dialog, its hostname and that announcement still agree.
    -SelfTest checks the decision rules without a desktop.
    Each announced entry is used once, so stale, unexpected and repeated dialogs are left alone. The Yes button is invoked
    through UI Automation, or, when the dialog's Yes button offers no UI Automation pattern, by sending BM_CLICK to that
    button's own window handle after proving it is a Button inside the verified dialog. The dialog is otherwise left for a
    person. The native click waits at most 3 seconds for an unresponsive dialog; a supervising script should also end this
    process after its stop file (demo.ps1 does). Nothing ever moves the mouse or clicks screen coordinates. Every other dialog is left alone. Nothing here changes machine-wide trust or relaxes certificate validation.

    The watcher stops at the stop file, at the timeout, when the announced test process has exited, or on Ctrl+C, and always
    releases its resources. Windows PowerShell 5.1 (UI Automation) in an interactive session.
#>
[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [string]$StopFile,
    [int]$TimeoutSeconds = 600,
    [switch]$Approve,
    [string]$AnnounceFile,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'

# The whole approval decision, kept pure so -SelfTest can exercise it without a desktop. The announcement lists only the
# operations of the lifecycle command that is running now; each entry can be used once.
function Resolve-Approval($announcement, $facts, $used) {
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
    if ($null -eq $entry) { $problems += 'no unused announced operation of the current command matches its thumbprint and operation' }
    [pscustomobject]@{ Problems = $problems; Entry = $entry }
}

if ($SelfTest) {
    $script:failed = 0
    function Assert-Self($condition, $label) {
        if ($condition) { Write-Host "PASS $label" } else { Write-Host "FAIL $label"; $script:failed++ }
    }

    $sha = 'A' * 40
    $other = 'B' * 40
    $facts = [pscustomobject]@{ Operation = 'install'; Thumbprint = $sha; Host = $true; ProcessId = 7 }
    $current = [pscustomobject]@{ pid = 7; expected = @([pscustomobject]@{ op = 'install'; sha1 = $sha }) }
    $none = @{}
    Assert-Self ((Resolve-Approval $current $facts $none).Problems.Count -eq 0) 'the announced operation of the current command is approved'
    $finished = [pscustomobject]@{ pid = 7; expected = @() }
    Assert-Self ((Resolve-Approval $finished $facts $none).Problems.Count -gt 0) 'an operation that completed without a dialog is withdrawn, so a later dialog for it is refused'
    Assert-Self ((Resolve-Approval $null $facts $none).Problems.Count -gt 0) 'nothing is approved without an announcement'
    Assert-Self ((Resolve-Approval $current $facts @{ "install:$sha" = $true }).Problems.Count -gt 0) 'a used entry cannot approve a repeated dialog'
    $deleteFacts = [pscustomobject]@{ Operation = 'delete'; Thumbprint = $sha; Host = $true; ProcessId = 7 }
    Assert-Self ((Resolve-Approval $current $deleteFacts $none).Problems.Count -gt 0) 'a different operation for the same certificate is refused'
    $otherFacts = [pscustomobject]@{ Operation = 'install'; Thumbprint = $other; Host = $true; ProcessId = 7 }
    Assert-Self ((Resolve-Approval $current $otherFacts $none).Problems.Count -gt 0) 'a different certificate is refused'
    $noHost = [pscustomobject]@{ Operation = 'install'; Thumbprint = $sha; Host = $false; ProcessId = 7 }
    Assert-Self ((Resolve-Approval $current $noHost $none).Problems.Count -gt 0) 'a dialog that does not name the hostname is refused'
    $foreign = [pscustomobject]@{ Operation = 'install'; Thumbprint = $sha; Host = $true; ProcessId = 8 }
    Assert-Self ((Resolve-Approval $current $foreign $none).Problems.Count -gt 0) 'a dialog of another process is refused'
    if ($script:failed -gt 0) { exit 1 }
    return
}

if (-not $OutputDirectory) { throw '-OutputDirectory is required.' }
if ($Approve -and -not $AnnounceFile) {
    throw '-Approve needs -AnnounceFile from the disposable scenario (--announce). Refusing to approve unverified dialogs.'
}

Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing
Add-Type -Namespace Native -Name Dpi -MemberDefinition '[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool SetProcessDPIAware();'
Add-Type -Namespace Native -Name Button -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr hwnd, uint flags);
[System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)] public static extern int GetClassName(IntPtr hwnd, System.Text.StringBuilder name, int count);
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern IntPtr SendMessageTimeout(IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam, uint flags, uint timeout, out IntPtr result);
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
            $decision = Resolve-Approval (Get-Announcement) $facts $used
            if ($decision.Problems.Count -gt 0) {
                Write-Warning ("Left '$name' alone: " + ($decision.Problems -join '; '))
                continue
            }

            # Revalidate immediately before acting, from fresh reads: the same window, the same dialog about the same certificate
            # naming the same hostname, and an announcement that still lists this operation for the command running now.
            Start-Sleep -Milliseconds 150
            $again = $null
            $recheck = $null
            try {
                $again = Get-DialogFacts $window
                $recheck = Resolve-Approval (Get-Announcement) $again $used
            }
            catch { }
            $pattern = $null
            if ($null -eq $again -or $null -eq $recheck -or $recheck.Problems.Count -gt 0 -or
                $window.Current.Name -ne $name -or $window.Current.NativeWindowHandle -ne $handle -or
                $again.ProcessId -ne $facts.ProcessId -or $again.Operation -ne $facts.Operation -or
                $again.Thumbprint -ne $facts.Thumbprint -or $again.Host -ne $facts.Host) {
                Write-Warning "Left '$name' alone: the dialog or the announcement changed after it was checked."
                continue
            }
            $entry = $recheck.Entry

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

                # Bounded: SMTO_BLOCK | SMTO_ABORTIFHUNG with a 3 second limit, so an unresponsive dialog cannot stall the watcher.
                $result = [IntPtr]::Zero
                $sent = [Native.Button]::SendMessageTimeout($button, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero, 3, 3000, [ref]$result)
                if ($sent -eq [IntPtr]::Zero) {
                    Write-Warning "Left '$name' for a person: its Yes button did not answer within 3 seconds."
                    continue
                }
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
