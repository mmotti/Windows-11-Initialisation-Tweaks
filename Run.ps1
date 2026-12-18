<#
.SYNOPSIS
    A comprehensive script for customizing Windows 11 settings, applying privacy enhancements etc.

.DESCRIPTION
    This script provides several functional and privacy related tweaks to Windows 11.
    For further information on the script actions, please see: https://github.com/mmotti/Windows-11-Initialisation-Tweaks?tab=readme-ov-file#features

.PARAMETER AllUsers
    A switch parameter. If present, the script will attempt to apply relevant settings
    (like specific registry tweaks) to the each user profile (including the current user).

.PARAMETER Debloat
    A switch parameter. If present, the script will attempt to debloat Windows by removing packages specified
    within the configuration file, and uninstall OneDrive (unless -KeepOneDrive is used).

.PARAMETER KeepOneDrive
    A switch parameter. Use with -Debloat to keep OneDrive installed.

.PARAMETER RestoreDefaults
    A switch parameter. Sets each setting the script changes back to the Windows default
    (registry values, and the Group Policy settings set back to Not Configured).
    Use with -AllUsers to restore the defaults for every user profile.

.PARAMETER NoWait
    A switch parameter. If present, the script will not pause at the end of execution.

.PARAMETER Verbose
    Show every individual change (each registry file, policy and app) instead of a summary.

.EXAMPLE
    .\Run.ps1
    See basic and advanced usage instructions here: https://github.com/mmotti/Windows-11-Initialisation-Tweaks?tab=readme-ov-file#usage

.LINK
    https://github.com/mmotti/Windows-11-Initialisation-Tweaks

.NOTES
    Author: mmotti (https://github.com/mmotti)
    Requires Windows 11 (Build 22000+).
    Requires PowerShell 5.1 or higher.
    Ensure the 'assets' folder structure exists relative to the script.
#>

[CmdletBinding(DefaultParameterSetName = 'CurrentUser')] # Define the default behaviour set
param(
    # Parameter Sets:
    #   CurrentUser / AllUsers                        - normal runs (-Debloat optional)
    #   CurrentUserKeepOneDrive / AllUsersKeepOneDrive - -KeepOneDrive, which requires -Debloat
    #   RestoreDefaults / RestoreDefaultsAllUsers     - set the script's settings back to the Windows defaults

    [Parameter(ParameterSetName = 'AllUsers', Mandatory = $true,
        HelpMessage = "Apply settings to all existing user accounts (excluding Default).")]
    [Parameter(ParameterSetName = 'AllUsersKeepOneDrive', Mandatory = $true)]
    [Parameter(ParameterSetName = 'RestoreDefaultsAllUsers', Mandatory = $true)]
    [switch]$AllUsers,

    [Parameter(ParameterSetName = 'CurrentUser', HelpMessage = "Debloat apps listed within the configuration file (and uninstall OneDrive).")]
    [Parameter(ParameterSetName = 'AllUsers')]
    [Parameter(ParameterSetName = 'CurrentUserKeepOneDrive', Mandatory = $true)]
    [Parameter(ParameterSetName = 'AllUsersKeepOneDrive', Mandatory = $true)]
    [switch]$Debloat,

    [Parameter(ParameterSetName = 'CurrentUserKeepOneDrive', Mandatory = $true,
        HelpMessage = "Keep OneDrive installed when using -Debloat.")]
    [Parameter(ParameterSetName = 'AllUsersKeepOneDrive', Mandatory = $true)]
    [switch]$KeepOneDrive,

    [Parameter(ParameterSetName = 'RestoreDefaults', Mandatory = $true,
        HelpMessage = "Set the script's settings back to the Windows defaults.")]
    [Parameter(ParameterSetName = 'RestoreDefaultsAllUsers', Mandatory = $true)]
    [switch]$RestoreDefaults,

    # Common Parameter (available in all sets)
    [Parameter(Mandatory = $false, HelpMessage = "Disable waiting on exit.")]
    [switch]$NoWait
)

Clear-Host

# CHECK CONSOLE PROCESS

if (([Environment]::Is64BitOperatingSystem) -and -not ([Environment]::Is64BitProcess)) {
    throw "Please use the standard PowerShell or Terminal application (not the x86 version)."
}

# CHECK ASSET EXISTENCE

$scriptPath = $MyInvocation.MyCommand.Path
$scriptParentDir = Split-Path $scriptPath -Parent

$ps1Path = Join-Path $scriptParentDir "assets\ps1"
$ps1Functions = Join-Path $ps1Path "Functions.ps1"

$ps1Path, $ps1Functions | ForEach-Object {
    if (!(Test-Path -Path $_)) {
        throw "Path not found: $_"
    }
}

# FUNCTION IMPORT

try {
    . $ps1Functions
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

# MAIN SCRIPT BODY

# Try wrapper so we can make use of finally.
try {

    $global:g_scriptPath = $scriptPath
    $global:g_scriptParentDir = $scriptParentDir

    $global:g_AllUsers = $AllUsers.IsPresent
    $global:g_RestoreDefaults = $RestoreDefaults.IsPresent

    # -Verbose shows per-item detail lines (Write-Status -Detail).
    # Reset the preference so built-in cmdlets don't add their own VERBOSE output.
    $global:g_Verbose = $VerbosePreference -eq 'Continue'
    $VerbosePreference = 'SilentlyContinue'

    $global:g_RegistryTweaksEnabled = $true

    # PRE-REQUISITES CHECK

    # Are we running Windows 11?
    if ([System.Environment]::OSVersion.Version.Build -lt 22000) {
        throw "Windows 11 is required for this script to run."
    }

    $edition = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID

    # Make sure we're running as the signed-in user (not elevated with another admin's credentials).
    # Only matters in Current User mode; -AllUsers targets profiles directly.

    if (!$global:g_AllUsers -and !(Test-IsInteractiveUser)) {
        throw "The script is elevated as a different account than the signed-in user. Run it from an administrator account, or use -AllUsers."
    }

    # Check for >1 user logged in when -AllUsers is used.

    if ($global:g_AllUsers) {
        if ((Get-ActiveUserSessionCount) -gt 1) {
            throw "There is more than one active user session. -AllUsers requires that you are the only signed-in user."
        }
    }

    # HEADER

    $onOff = @{ $true = "On"; $false = "Off" }
    $modeText = if ($global:g_AllUsers) { "All users" } else { "Current user" }

    Write-Host "Windows 11 Initialisation Tweaks" -ForegroundColor Cyan

    if ($RestoreDefaults) {
        Write-Host "Mode: Restore defaults ($($modeText.ToLower())) | Edition: $edition" -ForegroundColor DarkGray
    }
    else {
        Write-Host "Mode: $modeText | Edition: $edition | Debloat: $($onOff[[bool]$Debloat])" -ForegroundColor DarkGray
    }

    Write-Status -Status ACTION -Message "Preparing..."

    # Every tweak needs a matching file in assets\reg-defaults so it can be undone with -RestoreDefaults.
    $missingDefaults = @(Get-MissingRegDefaults -AssetsPath (Join-Path $global:g_scriptParentDir "assets"))

    foreach ($missing in $missingDefaults) {
        Write-Status -Status WARN -Message "No default file for $missing. It won't be restored by -RestoreDefaults." -Indent 1
    }

    if ($RestoreDefaults) {
        Write-Status -Status WARN -Message "Every setting this script changes will be reset to the Windows default, including the privacy options chosen during Windows setup. This is not a restore of your previous settings." -Indent 1

        if ($edition -notlike 'Core*') {
            Write-Status -Status WARN -Message "Every Group Policy setting this script uses will be set to Not Configured, even if it was set by you or someone else, not by this script. Other policies are left alone." -Indent 1
        }
        Write-Host
        $confirm = Read-Host "Type Y to continue"

        if ($confirm -notmatch '^\s*y(es)?\s*$') {
            Write-Status -Status INFO -Message "Cancelled. Nothing was changed." -Indent 1
            return
        }
    }

    # Windows 11 Home is not officially supported (it doesn't apply local Group Policy).
    if ($edition -like 'Core*') {
        Write-Status -Status WARN -Message "Windows 11 Home is not officially supported. Group Policy settings will be skipped and some tweaks may not work correctly." -Indent 1
    }

    $removeOneDrive = $Debloat -and !$KeepOneDrive

    if ($removeOneDrive) {
        Write-Status -Status WARN -Message "OneDrive will be uninstalled. Make sure your files are synced and available offline, or re-run with -KeepOneDrive." -Indent 1
    }

    # STOP EXPLORER

    $explorerStopSuccess = Stop-Explorer

    if (!$explorerStopSuccess) {
        Write-Status -Status WARN -Message "Explorer could not be stopped. Registry tweaks will be skipped." -Indent 1
    }

    # PERFORM REGISTRY TWEAKS
    # Skipped if explorer could not be stopped.

    if ($global:g_RegistryTweaksEnabled -eq $true -and $explorerStopSuccess -eq $true) {

        if ($RestoreDefaults) {
            Write-Status -Status ACTION -Message "Restoring registry defaults..."
            $regFolder = "assets\reg-defaults"
        }
        else {
            Write-Status -Status ACTION -Message "Applying registry tweaks..."
            $regFolder = "assets\reg"
        }

        $keyArray = Get-ChildItem -Path (Join-Path $global:g_scriptParentDir $regFolder) -Include *.reg -Recurse -ErrorAction SilentlyContinue

        $argParams = @{
            KeyArray = $keyArray
        }

        if ($global:g_AllUsers) {
            $argParams.AllUsers = $true
        }

        Import-RegKeys @argParams
    }

    # APPLY GROUP POLICY SETTINGS

    $policyFile = Join-Path $global:g_scriptParentDir "assets\txt\policies.txt"

    # Skipped on Windows 11 Home, which doesn't apply local Group Policy.
    if ($edition -notlike 'Core*' -and (Test-Path -Path $policyFile -PathType Leaf)) {
        Import-Policies -PolicyFile $policyFile -Clear:$RestoreDefaults
    }

    # RUN DEBLOAT

    if ($Debloat) {

        $debloatPath = Join-Path -Path $global:g_scriptParentDir -ChildPath "assets\txt\debloat.txt"

        if (Test-Path -Path $debloatPath -PathType Leaf) {

            $argParams = @{}

            if ($global:g_AllUsers) {
                $argParams.AllUsers = $true
            }

            Start-Debloat -DebloatConfig $debloatPath @argParams
        }
    }

    # The remaining tweaks aren't undone by -RestoreDefaults (see the README).

    if (!$RestoreDefaults) {

        # PUBLIC DESKTOP SHORTCUTS

        $publicDesktopShortcuts = @(
            'Microsoft Edge.lnk'
        )

        Remove-PublicDesktopShortcuts -ShortcutArray $publicDesktopShortcuts

        # NOTEPAD SETTINGS (CURRENT USER)

        Write-Status -Status ACTION -Message "Applying Notepad settings..."
        try {

            $notepadTweakPath = (Join-Path $global:g_scriptParentDir "assets\dat\WindowsNotepad\Settings.dat")

            $argParams = @{
                TweakPath = $notepadTweakPath
            }

            if ($global:g_AllUsers) {
                $argParams.AllUsers = $true
            }

            # Import-NotepadTweaks reports its own result.
            $null = Import-NotepadTweaks @argParams
        }
        catch {
            Write-Status -Status FAIL -Message "Failed to apply Notepad tweaks. Error: $($_.Exception.Message)" -Indent 1
        }

        # ONEDRIVE REMOVAL
        # Only with -Debloat, unless -KeepOneDrive is used.

        # Modes:
        # CurrentUser: Only run HKCU uninstallers.
        # AllUsers: Run uninstallers found in HKCU and HKLM, and notify of other user installations (if applicable).

        if ($removeOneDrive) {
            $argParams = @{}

            if ($global:g_AllUsers) {
                $argParams.AllUsers = $true
            }

            Remove-OneDrive @argParams
        }

        # ENABLE MS UPDATE

        Enable-MicrosoftUpdate
    }

    # RESURRECT EXPLORER

    Write-Status -Status ACTION -Message "Finishing up..."

    if ($explorerStopSuccess) {
        Start-Process -FilePath "explorer.exe"
        Write-Status -Status OK -Message "Explorer restarted." -Indent 1
    }

    # APPLY WALLPAPER CHANGES

    if (Update-Wallpaper) {
        Write-Status -Status OK -Message "Wallpaper applied." -Indent 1
    }
    else {
        Write-Status -Status FAIL -Message "Failed to apply wallpaper." -Indent 1
    }

    # REFRESH DESKTOP
    Update-Desktop

    if ($RestoreDefaults) {
        Write-Status -Status INFO -Message "Some settings can't be restored automatically. See Restoring Windows Defaults in the README." -Indent 1
        Write-Status -Status INFO -Message "Sign out and back in (or restart) to finish restoring." -Indent 1
    }
}
catch {
    Write-Status -Status FAIL -Message $_.Exception.Message -Indent 1
    $scriptFailed = $true
    exit 1
}
finally {
    # Never leave the user without a taskbar if the script stopped early.
    if ($explorerStopSuccess -and !(Get-Process -Name explorer -ErrorAction SilentlyContinue)) {
        Start-Process -FilePath "explorer.exe"
    }

    # SCRIPT CLEAN-UP
    Get-Variable -Scope Global -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "g_*" } | ForEach-Object { $_ | Remove-Variable -ErrorAction SilentlyContinue }

    # SCRIPT COMPLETE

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
