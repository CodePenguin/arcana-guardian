<#
.SYNOPSIS
    Screenshots and approves the Windows certificate trust dialogs of a disposable browser HTTPS run.

.DESCRIPTION
    Watches the interactive desktop for the "Security Warning" dialog Windows shows when a certificate is added to or
    removed from CurrentUser Root. Each dialog is cropped to its own window, saved as a PNG, and approved with its Yes
    button, so a remote, unattended run needs no one at the machine. Only the dialog's own bounds are captured.
    Run it beside a disposable scenario (for example `dotnet run --project tests/ArcanaGuardian.E2E -- --browser-https msedge`).
    It stops when the stop file appears or the timeout passes. Windows PowerShell 5.1 (UI Automation) in an interactive session.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$StopFile,
    [int]$TimeoutSeconds = 600
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing, System.Windows.Forms
Add-Type -Namespace Native -Name Dpi -MemberDefinition '[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool SetProcessDPIAware();'
Add-Type -Namespace Native -Name Mouse -MemberDefinition '[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y); [System.Runtime.InteropServices.DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);'
[void][Native.Dpi]::SetProcessDPIAware()
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null

$dialogs = [Windows.Automation.Condition]::TrueCondition
$root = [Windows.Automation.AutomationElement]::RootElement
$title = [Windows.Automation.AutomationElement]::NameProperty
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
$count = 0
$seen = @{}

while ((Get-Date) -lt $deadline -and -not ($StopFile -and (Test-Path $StopFile))) {
    $windows = $root.FindAll([Windows.Automation.TreeScope]::Children, $dialogs)
    foreach ($window in $windows) {
        $name = $window.Current.Name
        if ($name -notmatch 'Security Warning|Certificate') { continue }
        $yes = $window.FindFirst([Windows.Automation.TreeScope]::Descendants,
            (New-Object Windows.Automation.PropertyCondition($title, 'Yes')))
        if ($null -eq $yes) { continue }
        $id = $window.Current.NativeWindowHandle
        if ($seen.ContainsKey($id)) { continue }
        $seen[$id] = $true
        Start-Sleep -Milliseconds 400
        $rect = $window.Current.BoundingRectangle
        $bitmap = New-Object System.Drawing.Bitmap([int]$rect.Width, [int]$rect.Height)
        $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
        $graphics.CopyFromScreen([int]$rect.X, [int]$rect.Y, 0, 0, $bitmap.Size)
        $count++
        $file = Join-Path $OutputDirectory ('trust-dialog-{0:D2}.png' -f $count)
        $bitmap.Save($file, [System.Drawing.Imaging.ImageFormat]::Png)
        $graphics.Dispose(); $bitmap.Dispose()
        Write-Host "Captured '$name' to $file"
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
    }

    Start-Sleep -Milliseconds 300
}

Write-Host "Captured $count dialog(s)."
