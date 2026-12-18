function Invoke-OtherTweaks {
    $userArgs = Get-UserScopeArgs

    Remove-PublicDesktopShortcuts -ShortcutArray @('Microsoft Edge.lnk')

    Write-Status -Status ACTION -Message "Applying Notepad settings..."
    try {
        $notepadTweakPath = Join-Path $global:g_scriptParentDir "assets\dat\WindowsNotepad\Settings.dat"
        # Import-NotepadTweaks reports its own result.
        $null = Import-NotepadTweaks -TweakPath $notepadTweakPath @userArgs
    }
    catch {
        Write-Status -Status FAIL -Message "Failed to apply Notepad tweaks. Error: $($_.Exception.Message)" -Indent 1
    }

    Enable-MicrosoftUpdate
}

function Import-NotepadTweaks {

    [CmdletBinding(DefaultParameterSetName = 'CurrentUser')]
    param (

        [Parameter(ParameterSetName = 'AllUsers',
            Mandatory = $false,
            HelpMessage = "Apply settings to all existing user accounts (excluding Default).")]
        [switch]$AllUsers,

        [Parameter(Mandatory = $true,
            HelpMessage = "Location of your tweaked settings file.")]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({
                $fileName = Split-Path -Path $_ -Leaf
                if ($fileName -eq 'settings.dat') {
                    $true
                }
                else {
                    throw "The file specified by TweakPath must be named 'settings.dat'. Found: '$fileName'"
                }
            })]
        [string]$TweakPath
    )

    if (!(Test-Path -Path $TweakPath -PathType Leaf)) {
        Write-Status -Status FAIL -Message "Path not found: $TweakPath" -Indent 1
        return $false
    }

    $appxPackage = Get-AppxPackage -Name "Microsoft.WindowsNotepad" -ErrorAction SilentlyContinue

    if (!$appxPackage) {
        Write-Status -Status INFO -Message "Notepad is not installed. Skipped." -Indent 1
        return $true
    }

    $notepadRelativePath = "Packages\$($appxPackage.PackageFamilyName)\Settings\settings.dat"

    $targetBasePaths = @()

    switch ($PSCmdlet.ParameterSetName) {
        'AllUsers' {
            $targetBasePaths = Get-AllUserProfilePaths | ForEach-Object { Join-Path $_ "AppData\Local" }
            if ($targetBasePaths.Count -eq 0) {
                Write-Status -Status WARN -Message "No user profile paths found for AllUsers mode." -Indent 1
                return $false
            }
            Write-Status -Status INFO -Message "Targeting $($targetBasePaths.Count) user profiles." -Indent 1 -Detail
        }
        'CurrentUser' {
            # Default case
            $targetBasePaths += $env:LOCALAPPDATA
            Write-Status -Status INFO -Message "Targeting Current User profile." -Indent 1 -Detail
        }
    }

    $getNotepadProcess = { Get-Process -Name Notepad -ErrorAction SilentlyContinue }

    if (& $getNotepadProcess) {

        Write-Status -Status WARN "Please close Notepad to continue (ALT+TAB to the window)." -Indent 1
        Write-Status -Status WARN "If another user has Notepad open, use CTRL + SHIFT + ESC and force close all Notepad tasks." -Indent 1

        while (& $getNotepadProcess) {
            Start-Sleep -Milliseconds 500
        }

        Write-Status -Status OK -Message "Notepad process closed." -Indent 1
    }
    else {
        Write-Status -Status OK -Message "No Notepad process detected." -Indent 1 -Detail
    }

    $errorCount = 0
    foreach ($basePath in $targetBasePaths) {

        $destinationPath = Join-Path $basePath $notepadRelativePath
        $destinationDir = Split-Path $destinationPath -Parent

        try {

            if (!(Test-Path -Path $destinationDir)) {
                New-Item -Path $destinationDir -ItemType Directory -Force -ErrorAction Stop | Out-Null
            }

            Copy-Item $TweakPath $destinationPath -Force -ErrorAction Stop
            Write-Status -Status OK -Message "Copied to: $destinationPath" -Indent 1 -Detail
        }
        catch {
            $errorCount++
            Write-Status -Status FAIL -Message "Failed to copy settings to: $destinationPath" -Indent 1
        }
    }

    $userCount = @($targetBasePaths).Count
    $users = if ($userCount -eq 1) { "1 user" } else { "$userCount users" }

    if ($errorCount -eq 0) {
        Write-Status -Status OK -Message "Notepad settings applied ($users)." -Indent 1
        return $true
    }
    else {
        Write-Status -Status WARN -Message "Notepad settings failed for $errorCount of $users." -Indent 1
        return $false
    }
}

function Enable-MicrosoftUpdate {
    # Settings > Windows Update > Advanced options > Receive updates for other Microsoft products
    [CmdletBinding()]
    param ()

    $muServiceId = '7971f918-a847-4430-9279-4a52d1efe18d'
    $uxSettingsKey = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'

    Write-Status -Status ACTION -Message "Enabling updates for other Microsoft products..."

    # Registering the service is what actually turns it on.
    try {
        $serviceManager = New-Object -ComObject Microsoft.Update.ServiceManager
        # 7 = pending + online + Automatic Updates registration.
        $null = $serviceManager.AddService2($muServiceId, 7, '')
        Write-Status -Status OK -Message "Microsoft Update service registered." -Indent 1 -Detail
    }
    catch {
        Write-Status -Status FAIL -Message "Failed to register Microsoft Update service. Error: $($_.Exception.Message)" -Indent 1
        return
    }

    # This only makes the toggle in Settings show as on.
    try {
        if (-not (Test-Path $uxSettingsKey)) {
            $null = New-Item -Path $uxSettingsKey -Force
        }
        Set-ItemProperty -Path $uxSettingsKey -Name 'AllowMUUpdateService' -Value 1 -Type DWord -Force
        Write-Status -Status OK -Message "Settings toggle updated." -Indent 1 -Detail
        Write-Status -Status OK -Message "Updates for other Microsoft products enabled." -Indent 1
    }
    catch {
        Write-Status -Status FAIL -Message "Failed to set AllowMUUpdateService. Error: $($_.Exception.Message)" -Indent 1
    }
}

function Set-PowerPlan {

    try {

        $powerSchemes = powercfg /list

        if ($LASTEXITCODE -ne 0) {
            throw "Unable to query available power schemes."
        }

        if ([string]::IsNullOrWhiteSpace($powerSchemes)) {
            throw "No power schemes were returned by the query."
        }

        $targetPlan = "Balanced"

        # Use regex matching against the power plan list in case M$ ever decides to change them.
        $activeSchemeGUID = [regex]::Match($powerSchemes, 'Power Scheme GUID: ([a-f0-9-]+)\s+\([^\)]+\)\s*\*').Groups[1].Value
        $desiredSchemeGUID = [regex]::Match($powerSchemes, "Power Scheme GUID: ([a-f0-9-]+)\s+\($targetPlan\)").Groups[1].Value

        # The target plan for whatever reason is not available on this system.
        if (!$desiredSchemeGUID) {
            Write-Status -Status WARN -Message "The desired power plan ($targetPlan) was not found on this system." -Indent 1
            return $false
        }

        # The current scheme is the desired scheme.
        if ($activeSchemeGUID -eq $desiredSchemeGUID) {
            Write-Status -Status OK -Message "`"$targetPlan`" already active." -Indent 1
            # The current scheme is not the desired scheme.
        }
        else {
            Write-Status -Status ACTION -Message "Setting active power plan to: $targetPlan" -Indent 1
            powercfg /setactive $desiredSchemeGUID
            if ($LASTEXITCODE -ne 0) {
                throw "An error occurred: $($_.Exception.Message)"
            }
            else {
                Write-Status -Status OK -Message "Successfully applied `"$targetPlan`" power plan." -Indent 1
            }
        }

        $hasBattery = $false

        try {
            $hasBattery = [bool](Get-CimInstance -ClassName Win32_Battery -ErrorAction Stop)
        }
        catch {
            Write-Status -Status WARN -Message "It was not possible to determine whether a battery is present." -Indent 1
            Write-Status -Status WARN -Message "Skipping sleep mode modification (battery check failed)." -Indent 1
            # Return true as this is a mission critical issue.
            return $true
        }

        # Disable sleep mode for machines that don't have a battery installed.
        if (!$hasBattery) {
            powercfg /change standby-timeout-ac 0
            if ($LASTEXITCODE -eq 0) {
                Write-Status -Status OK -Message "Sleep mode disabled." -Indent 1
            }
            else {
                throw "Unable to disable sleep mode."
            }
        }
        else {
            Write-Status -Status INFO -Message "Skipping sleep mode modification (battery detected)." -Indent 1
        }

        return $true
    }
    catch {
        Write-Status -Status FAIL -Message $_.Exception.Message -Indent 1
        return $false
    }
}
