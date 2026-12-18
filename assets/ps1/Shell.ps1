Add-Type @"
using System;
using System.Runtime.InteropServices;

public class User32 {
    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool SystemParametersInfo(uint action, uint param, IntPtr vparam, uint init);
}

public class RefreshDesktop
{
    [DllImport("user32.dll", SetLastError = true)]
    public static extern IntPtr FindWindow(string lpClassName, string lpWindowName);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool PostMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

    public const uint WM_KEYDOWN = 0x0100;
    public const uint WM_KEYUP = 0x0101;
    public const int VK_F5 = 0x74; // Virtual-key code for the F5 key

    public static void Refresh()
    {
        IntPtr hWnd = FindWindow("Progman", "Program Manager");
        if (hWnd == IntPtr.Zero)
        {
            throw new Exception("Could not find the desktop window.");
        }

        PostMessage(hWnd, WM_KEYDOWN, (IntPtr)VK_F5, IntPtr.Zero);
        PostMessage(hWnd, WM_KEYUP, (IntPtr)VK_F5, IntPtr.Zero);
    }
}
"@

function Stop-Explorer {

    $getExplorerProcess = { Get-Process -Name "explorer" -ErrorAction SilentlyContinue }

    if (& $getExplorerProcess) {

        $null = taskkill.exe /im explorer.exe /f 2>&1

        if ($LASTEXITCODE -eq 0) {
            Write-Status -Status OK -Message "Explorer stopped." -Indent 1
            return $true
        }
        else {
            Write-Status -Status FAIL -Message "Failed to stop explorer." -Indent 1
            return $false
        }
    }

    return $true
}

function Wait-RegeditExit {

    $getRegeditProcess = { Get-Process -Name regedit -ErrorAction SilentlyContinue }

    if (& $getRegeditProcess) {
        Write-Status -Status WARN -Message "Please close regedit (ALT+TAB) to the window." -Indent 1
    }

    while (& $getRegeditProcess) {
        Start-Sleep -Milliseconds 500
    }
}

<#

function Start-Explorer {
    [CmdletBinding()]
    param (
        [bool]$ExplorerStoppedSuccessfully
    )

    $getExplorerProcess = {Get-Process -Name "explorer" -ErrorAction SilentlyContinue}

    Write-Status -Status ACTION -Message "Restarting explorer..."

    if ($ExplorerStoppedSuccessfully) {
        try {
            Start-Process "explorer.exe"
        }
        catch {
            Write-Status -Status FAIL -Message "Failed to restart explorer " -Indent 1
        }
    } else {
        Stop-Process -Name explorer -Force
    }

    if (!(& $getExplorerProcess)) {

        Write-Status -Status ACTION "Waiting for explorer process..." -Indent 1

        while (!(& $getExplorerProcess)) {
            Start-Sleep -Milliseconds 500
        }
    }

    Write-Status -Status OK -Message "Explorer restarted." -Indent 1
}
#>

function Update-Wallpaper {

    $SPI_SETDESKWALLPAPER = 0x0014
    $SPIF_UPDATEINIFILE = 0x01
    $SPIF_SENDCHANGE = 0x02

    return [User32]::SystemParametersInfo($SPI_SETDESKWALLPAPER, 0, [IntPtr]::Zero, $SPIF_UPDATEINIFILE -bor $SPIF_SENDCHANGE)
}

function Update-Desktop {

    Write-Status -Status ACTION "Waiting for Windows Desktop shell..." -Indent 1 -Detail

    $deadline = (Get-Date).AddSeconds(30)
    while ([RefreshDesktop]::FindWindow("Progman", "Program Manager") -eq [IntPtr]::Zero) {
        if ((Get-Date) -gt $deadline) {
            Write-Status -Status WARN -Message "The desktop did not appear in time. It will refresh at your next sign-in." -Indent 1
            return
        }
        Start-Sleep -Milliseconds 500
    }

    Write-Status -Status OK -Message "Desktop shell located." -Indent 1 -Detail

    [RefreshDesktop]::Refresh()
    Write-Status -Status OK -Message "Desktop refreshed." -Indent 1
}

function Remove-PublicDesktopShortcuts {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [array]$ShortcutArray
    )

    if (@($ShortcutArray).Count -gt 0) {

        Write-Status -Status ACTION -Message "Removing Public Desktop shortcuts..."

        $shortcuts = @($ShortcutArray |
            ForEach-Object { Join-Path "$env:SystemDrive\Users\Public\Desktop" $_ } |
            Where-Object { (Test-Path $_) -and $_ -match "\.lnk$" })

        if ($shortcuts.Count -eq 0) {
            Write-Status -Status OK -Message "Nothing to remove." -Indent 1
        }

        foreach ($shortcut in $shortcuts) {
            try {
                Remove-Item -LiteralPath $shortcut -Force -ErrorAction Stop
                Write-Status -Status OK -Message "Removed $(Split-Path $shortcut -Leaf)." -Indent 1
            }
            catch {
                Write-Status -Status FAIL -Message "Failed to remove $(Split-Path $shortcut -Leaf)." -Indent 1
            }
        }
    }
}

function Complete-Run {
    param (
        [switch]$RestartExplorer
    )

    Write-Status -Status ACTION -Message "Finishing up..."

    if ($RestartExplorer) {
        Start-Process -FilePath "explorer.exe"
        Write-Status -Status OK -Message "Explorer restarted." -Indent 1
    }

    if (Update-Wallpaper) {
        Write-Status -Status OK -Message "Wallpaper applied." -Indent 1
    }
    else {
        Write-Status -Status FAIL -Message "Failed to apply wallpaper." -Indent 1
    }

    Update-Desktop

    if ($global:g_RestoreDefaults) {
        Write-Status -Status INFO -Message "Some settings can't be restored automatically. See Restoring Windows Defaults in the README." -Indent 1
        Write-Status -Status INFO -Message "Sign out and back in (or restart) to finish restoring." -Indent 1
    }
}
