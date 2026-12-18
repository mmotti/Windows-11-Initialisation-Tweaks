function Write-Status {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateSet("INFO", "ACTION", "OK", "FAIL", "WARN", IgnoreCase = $true)]
        [string] $Status,

        [Parameter(Mandatory = $true, Position = 1)]
        [ValidateNotNullOrEmpty()]
        [string] $Message,

        [int] $Indent = 0,

        # Only shown with -Verbose.
        [switch] $Detail
    )

    if ($Detail -and !$global:g_Verbose) {
        return
    }

    if ($Status -eq "ACTION" -and $Indent -eq 0) {
        Write-Host
    }

    $okPrefix = "[OK]"
    $failPrefix = "[FAIL]"
    $warningPrefix = "[WARN]"
    $actionPrefix = "[>>]"
    $infoPrefix = "[i]"

    switch ($Status.ToUpperInvariant()) {
        "ACTION" {
            $prefix = $actionPrefix; $colour = "Blue"
        }
        "OK" {
            $prefix = $okPrefix; $colour = "Green"
        }
        "FAIL" {
            $prefix = $failPrefix; $colour = "Red"
        }
        "WARN" {
            $prefix = $warningPrefix; $colour = "Yellow"
        }
        "INFO" {
            $prefix = $infoPrefix; $colour = "White"
        }
        default {
            $prefix = $null; $colour = "White"
        }
    }

    if ($Indent -gt 0) {
        Write-Host ("`t" * $Indent) -NoNewline
    }

    if ($prefix) {
        Write-Host $prefix -ForegroundColor $colour -NoNewline
        $Message = " $Message"
    }

    Write-Host $Message
}

function Test-IsAdminElevated {
    return ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::
        GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")
}

function Test-IsInteractiveUser {
    # Check that the script is running in the logged-in user's context.
    # After elevation as a standard user there's a chance that the script will
    # be running under an admin's context instead of the user.

    $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

    $sessionId = (Get-Process -Id $PID).SessionId

    # Explorer in our session belongs to whoever is signed in.
    $explorer = Get-CimInstance -ClassName Win32_Process `
        -Filter "Name = 'explorer.exe' AND SessionId = $sessionId" -ErrorAction SilentlyContinue |
        Select-Object -First 1

    # No explorer (e.g. Sandbox at logon), nothing to compare.
    if (!$explorer) {
        return $true
    }

    $ownerSid = (Invoke-CimMethod -InputObject $explorer -MethodName GetOwnerSid).Sid

    return ($ownerSid -eq $currentSid)
}

function Get-ElevatedTerminal {

    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$OriginalParameters,
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$ScriptPath
    )

    if (Test-IsAdminElevated) {
        return
    }

    # Sanity check script path
    if (!((Test-Path -Path $ScriptPath -PathType Leaf) -and $ScriptPath -match "\.ps1$" )) {
        throw "Path not found or invalid PS1 file: $ScriptPath"
    }

    $baseArguments = @(
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", "`"$ScriptPath`""
    )

    Write-Status -Status WARN -Message "Attempting to relaunch the script with elevated privileges..."

    $additionalArgs = @()

    if ($OriginalParameters.Count -gt 0) {
        foreach ($param in $OriginalParameters.GetEnumerator()) {
            $key = $param.Key
            $value = $param.Value

            if ($value -is [switch]) {
                if ($value.IsPresent) {
                    $additionalArgs += "-$key"
                }
            }
            elseif ($null -eq $value) {
                $additionalArgs += "-$key"
            }
            else {
                $formattedValue = "`"$value`""
                $additionalArgs += "-$key", $formattedValue
            }
        }
    }

    $cmdToRun = ""
    $finalArgumentList = @()

    if (Get-Command wt.exe -ErrorAction SilentlyContinue) {
        $cmdToRun = "wt.exe"
        $finalArgumentList = @(
            "new-tab",
            "-p",
            "powershell",
            "powershell.exe"
        ) + $baseArguments + $additionalArgs
    }
    else {
        $cmdToRun = "powershell.exe"
        $finalArgumentList = $baseArguments + $additionalArgs
    }

    try {
        Start-Process $cmdToRun -ArgumentList $finalArgumentList -Verb RunAs -ErrorAction Stop
        exit 0
    }
    catch {
        Write-Error "Failed to start elevated process: $($_.Exception.Message)"
        exit 1
    }
}

function Get-ActiveUserSessionCount {

    # Sanity check to ignore calls if not using the correct switch.
    if (!$global:g_AllUsers) {
        return 0
    }

    try {
        $null = Get-Command -Name quser -ErrorAction Stop
        $quserOutputLines = quser /server:$env:COMPUTERNAME 2>&1
        if (!$?) {
            throw
        }
        # Skip the header row and return count of active sessions.
        return @($quserOutputLines | Select-Object -Skip 1).Count
    }
    catch {
        Write-Status -Status FAIL -Message "Unable to determine the number of active user sessions." -Indent 1
        Write-Status -Status WARN -Message "The -AllUsers parameter requires that you be the sole logged-in user." -Indent 1
        if (Read-YesNo -Prompt "[>>] Confirm that you are the only logged-in user") {
            return 1
        }
        return 100
    }
}

function Read-YesNo {
    # Asks the same question until it gets y or n.
    param (
        [string]$Prompt
    )

    while ($true) {
        $answer = "$(Read-Host "$Prompt (y/n)")".Trim()

        if ($answer -match '^y(es)?$') {
            return $true
        }

        if ($answer -match '^no?$') {
            return $false
        }
    }
}

function Get-UserScopeArgs {
    if ($global:g_AllUsers) {
        return @{ AllUsers = $true }
    }
    return @{}
}

function Assert-Prerequisites {
    if ([System.Environment]::OSVersion.Version.Build -lt 22000) {
        throw "Windows 11 is required for this script to run."
    }

    # Make sure we're not elevated as a different user (doesn't matter for -AllUsers).
    if (!$global:g_AllUsers -and !(Test-IsInteractiveUser)) {
        throw "The script is elevated as a different account than the signed-in user. Run it from an administrator account, or use -AllUsers."
    }

    if ($global:g_AllUsers -and (Get-ActiveUserSessionCount) -gt 1) {
        throw "There is more than one active user session. -AllUsers requires that you are the only signed-in user."
    }
}

function Write-RunHeader {
    param (
        [string]$Edition,
        [hashtable]$Options
    )

    $action = if ($Options.RestoreDefaults) { "Restore defaults" }
    elseif ($Options.Tweaks -and $Options.Debloat) { "Tweaks and debloat" }
    elseif ($Options.Tweaks) { "Tweaks" }
    else { "Debloat" }

    $users = if ($Options.AllUsers) { "All users" } else { "Current user" }
    $line = "Mode: $action | Users: $users | Edition: $Edition"

    if ($Options.Debloat) {
        $line += " | OneDrive: $(if ($Options.RemoveOneDrive) { 'Remove' } else { 'Keep' })"
    }

    Write-Host $line -ForegroundColor DarkGray
}

function Remove-StaleTempFiles {
    # Our temp files all start with W11Tweaks_
    Get-ChildItem -Path $env:TEMP -Filter "W11Tweaks_*" -Force -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}

function Confirm-RestoreDefaults {
    param (
        [switch]$IsHome
    )

    Write-Status -Status WARN -Message "Every setting this script changes will be reset to the Windows default, including the privacy options chosen during Windows setup. This is not a restore of your previous settings." -Indent 1

    if (!$IsHome) {
        Write-Status -Status WARN -Message "Every Group Policy setting this script uses will be set to Not Configured, even if it was set by you or someone else, not by this script. Other policies are left alone." -Indent 1
    }

    Write-Host

    if (!(Read-YesNo -Prompt "Continue?")) {
        Write-Status -Status INFO -Message "Cancelled. Nothing was changed." -Indent 1
        return $false
    }

    return $true
}
