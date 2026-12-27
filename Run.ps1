<#
.SYNOPSIS
    A comprehensive script for customizing Windows 11 settings, applying privacy enhancements etc.

.DESCRIPTION
    This script provides several functional and privacy related tweaks to Windows 11.
    Run it without -Tweaks, -Debloat or -RestoreDefaults to choose what to do from a menu.
    For further information on the script actions, please see: https://github.com/mmotti/Windows-11-Initialisation-Tweaks?tab=readme-ov-file#features

.PARAMETER Tweaks
    Apply the registry tweaks, Group Policy settings and other settings.
    Can be combined with -Debloat.

.PARAMETER Debloat
    Remove the apps listed within the configuration file, and uninstall OneDrive (unless -KeepOneDrive is used).
    Can be combined with -Tweaks.

.PARAMETER KeepOneDrive
    Use with -Debloat to keep OneDrive installed.

.PARAMETER RestoreDefaults
    Set each setting the script changes back to the Windows default
    (registry values, and the Group Policy settings set back to Not Configured).

.PARAMETER AllUsers
    Apply to each user profile (including the current user) instead of only the current user.
    Works with every option, and with the menu.

.PARAMETER NoWait
    Do not pause at the end of execution.

.PARAMETER Verbose
    Show every individual change (each registry file, policy and app) instead of a summary.

.EXAMPLE
    .\Run.ps1
    .\Run.ps1 -Tweaks -Debloat -AllUsers
    See basic and advanced usage instructions here: https://github.com/mmotti/Windows-11-Initialisation-Tweaks?tab=readme-ov-file#options

.LINK
    https://github.com/mmotti/Windows-11-Initialisation-Tweaks

.NOTES
    Author: mmotti (https://github.com/mmotti)
    Requires Windows 11 (Build 22000+).
    Requires PowerShell 5.1 or higher and administrator rights.
    Ensure the 'assets' folder structure exists relative to the script.
#>

[CmdletBinding(DefaultParameterSetName = 'Menu')]
param(
    # No option switches = show the menu.

    [Parameter(ParameterSetName = 'Tweaks', Mandatory = $true,
        HelpMessage = "Apply the registry tweaks, Group Policy settings and other settings.")]
    [Parameter(ParameterSetName = 'TweaksDebloat', Mandatory = $true)]
    [switch]$Tweaks,

    [Parameter(ParameterSetName = 'Debloat', Mandatory = $true,
        HelpMessage = "Remove the apps listed within the configuration file (and uninstall OneDrive).")]
    [Parameter(ParameterSetName = 'TweaksDebloat', Mandatory = $true)]
    [switch]$Debloat,

    [Parameter(ParameterSetName = 'Debloat', HelpMessage = "Keep OneDrive installed when using -Debloat.")]
    [Parameter(ParameterSetName = 'TweaksDebloat')]
    [switch]$KeepOneDrive,

    [Parameter(ParameterSetName = 'RestoreDefaults', Mandatory = $true,
        HelpMessage = "Set the script's settings back to the Windows defaults.")]
    [switch]$RestoreDefaults,

    # Usable with any option.

    [Parameter(Mandatory = $false, HelpMessage = "Apply to all existing user accounts (excluding Default).")]
    [switch]$AllUsers,

    [Parameter(Mandatory = $false, HelpMessage = "Disable waiting on exit.")]
    [switch]$NoWait
)

Clear-Host

if (([Environment]::Is64BitOperatingSystem) -and -not ([Environment]::Is64BitProcess)) {
    throw "Please use the standard PowerShell or Terminal application (not the x86 version)."
}

# LOAD FUNCTIONS

$scriptPath = $MyInvocation.MyCommand.Path
$scriptParentDir = Split-Path $scriptPath -Parent

try {
    $functionFiles = @(Get-ChildItem -Path (Join-Path $scriptParentDir "assets\ps1") -Filter *.ps1 -File -ErrorAction Stop)

    if ($functionFiles.Count -eq 0) {
        throw "No function files found in assets\ps1."
    }

    foreach ($file in $functionFiles) {
        . $file.FullName
    }
}
catch {
    # Write-Status may not exist if the import failed.
    Write-Host "[FAIL] $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

# ELEVATE TERMINAL

try {
    Get-ElevatedTerminal -OriginalParameters $PSBoundParameters -ScriptPath $scriptPath
}
catch {
    Write-Status -Status FAIL -Message $_.Exception.Message
    exit 1
}

# MAIN

try {
    $global:g_scriptPath = $scriptPath
    $global:g_scriptParentDir = $scriptParentDir
    $global:g_RegistryTweaksEnabled = $true

    # Stop built-in cmdlets adding their own verbose output.
    $global:g_Verbose = $VerbosePreference -eq 'Continue'
    $VerbosePreference = 'SilentlyContinue'

    $edition = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
    $isHome = $edition -like 'Core*'
    $editionName = if ($isHome) { "Home" } elseif ($edition -like 'Professional*') { "Pro" } else { $edition }

    Write-Host "Windows 11 Initialisation Tweaks" -ForegroundColor Cyan

    # Make the Home limitation clear before anything is chosen.
    if ($isHome) {
        Write-HomeEditionNotice
    }

    # MENU / SWITCHES

    $fromMenu = $PSCmdlet.ParameterSetName -eq 'Menu'

    if ($fromMenu) {
        $options = Show-RunMenu -AllUsers:$AllUsers

        if (!$options) {
            return
        }

        # Only keep the title and mode on screen once the menu is done.
        Clear-Host
        Write-Host "Windows 11 Initialisation Tweaks" -ForegroundColor Cyan
    }
    else {
        $options = @{
            Tweaks          = $Tweaks.IsPresent
            Debloat         = $Debloat.IsPresent
            RemoveOneDrive  = $Debloat.IsPresent -and !$KeepOneDrive
            RestoreDefaults = $RestoreDefaults.IsPresent
            AllUsers        = $AllUsers.IsPresent
        }
    }

    $global:g_AllUsers = $options.AllUsers
    $global:g_RestoreDefaults = $options.RestoreDefaults

    # Debloat on its own doesn't touch the registry or policies.
    $changesSettings = $options.Tweaks -or $options.RestoreDefaults

    Assert-Prerequisites
    Write-RunHeader -Edition $editionName -Options $options

    # PREPARE

    Write-Status -Status ACTION -Message "Preparing..."

    # Clear up after any previous run that was closed early.
    Remove-StaleTempFiles

    if ($changesSettings) {
        Test-RegDefaults
    }

    if ($options.RestoreDefaults -and !(Confirm-RestoreDefaults -IsHome:$isHome)) {
        return
    }

    # Home doesn't support local Group Policy.
    if ($isHome -and $changesSettings) {
        Write-Status -Status WARN -Message "Windows 11 Home: the Group Policy settings will be skipped." -Indent 1
    }

    # Already shown by the menu.
    if ($options.RemoveOneDrive -and !$fromMenu) {
        Write-Status -Status WARN -Message "OneDrive will be uninstalled. Make sure your files are synced and available offline, or re-run with -KeepOneDrive." -Indent 1
    }

    # STOP EXPLORER
    if ($changesSettings) {
        $explorerStopped = Stop-Explorer

        if (!$explorerStopped) {
            Write-Status -Status WARN -Message "Explorer could not be stopped. Registry tweaks will be skipped." -Indent 1
        }
    }

    # REGISTRY

    if ($explorerStopped) {
        Invoke-RegistryTweaks -Defaults:$options.RestoreDefaults
    }

    # GROUP POLICY

    if ($changesSettings -and !$isHome) {
        Import-Policies -PolicyFile (Join-Path $global:g_scriptParentDir "assets\txt\policies.txt") -Clear:$options.RestoreDefaults
    }

    # DEBLOAT

    if ($options.Debloat) {
        Invoke-Debloat -RemoveOneDrive:$options.RemoveOneDrive
    }

    # OTHER TWEAKS

    if ($options.Tweaks) {
        Invoke-OtherTweaks
    }

    # FINISH

    if ($changesSettings) {
        Complete-Run -RestartExplorer:$explorerStopped
    }
}
catch {
    Write-Status -Status FAIL -Message $_.Exception.Message -Indent 1
    $scriptFailed = $true
    exit 1
}
finally {
    # Never leave the user without a taskbar if the script stopped early.
    if ($explorerStopped -and !(Get-Process -Name explorer -ErrorAction SilentlyContinue)) {
        Start-Process -FilePath "explorer.exe"
    }

    # LGPO.exe is only left in TEMP if the script folder was read-only.
    if ($global:g_LgpoTempPath -and (Test-Path -LiteralPath $global:g_LgpoTempPath)) {
        Remove-Item -LiteralPath $global:g_LgpoTempPath -Recurse -Force -ErrorAction SilentlyContinue
    }

    # SCRIPT CLEAN-UP
    Get-Variable -Scope Global -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "g_*" } | ForEach-Object { $_ | Remove-Variable -ErrorAction SilentlyContinue }

    Write-Host
    if ($scriptFailed) {
        Write-Status -Status FAIL -Message "Script stopped because of the error above."
    }
    else {
        Write-Status -Status OK -Message "Script execution complete."
    }

    if (!$NoWait) {
        Write-Host
        Write-Status -Status INFO -Message "Press any key to continue..."
        $null = $host.UI.RawUI.ReadKey("NoEcho, IncludeKeyDown")
    }
}
