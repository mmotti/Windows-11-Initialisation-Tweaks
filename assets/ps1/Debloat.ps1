function Invoke-Debloat {
    param (
        [switch]$RemoveOneDrive
    )

    $userArgs = Get-UserScopeArgs
    $debloatPath = Join-Path -Path $global:g_scriptParentDir -ChildPath "assets\txt\debloat.txt"

    if (Test-Path -Path $debloatPath -PathType Leaf) {
        Start-Debloat -DebloatConfig $debloatPath @userArgs
    }

    if ($RemoveOneDrive) {
        Remove-OneDrive @userArgs
    }
}

function Start-Debloat {
    [CmdletBinding(DefaultParameterSetName = 'CurrentUser')]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$DebloatConfig,

        [Parameter(ParameterSetName = 'AllUsers',
            Mandatory = $false,
            HelpMessage = "Apply settings to all existing user accounts (excluding Default).")]
        [switch]$AllUsers
    )

    # Sanity check for path

    if (!((Test-Path -Path $DebloatConfig -PathType Leaf) -and $DebloatConfig -match "\.txt$")) {
        Write-Status -Status WARN -Message "Debloat config file was not found: $DebloatConfig"
        return
    }

    $debloatConfigContent = Get-Content -Path $DebloatConfig -ErrorAction SilentlyContinue |
    Sort-Object -Unique |
    ForEach-Object { $_.Trim(" *") } |
    Where-Object { ![string]::IsNullOrEmpty($_) }

    if (!$debloatConfigContent) {
        Write-Status -Status WARN -Message "No content was found within: $DebloatConfig"
        return
    }

    $appxPackageArgs = @{}
    if ($PSCmdlet.ParameterSetName -eq "AllUsers") {
        $appxPackageArgs.AllUsers = $true
    }

    $mode = switch ($PSCmdlet.ParameterSetName) {
        "CurrentUser" {
            "Current User"
        }
        "AllUsers" {
            "All Users"
        }
        Default {
            $null
        }
    }

    Write-Status -Status ACTION -Message "Removing apps listed in debloat.txt ($mode)..."
    Write-Status -Status INFO -Message "Checking $(@($debloatConfigContent).Count) apps. This can take a minute..." -Indent 1

    $removedCount = 0

    # Only query the package lists once (it's slow).
    $allInstalledPackages = @(Get-AppxPackage @appxPackageArgs -ErrorAction SilentlyContinue)
    $allProvisionedPackages = @()
    if ($PSCmdlet.ParameterSetName -eq "AllUsers") {
        $allProvisionedPackages = @(Get-AppxProvisionedPackage -Online)
    }

    $debloatConfigContent | ForEach-Object {

        # Add the wildcards to our trimmed strings.
        $appName = "*$_*"
        $appRemoved = $false

        Write-Status -Status ACTION -Message "Processing: $appName" -Indent 1 -Detail

        # Provisioned packages (for new users) first, as Remove-AppxPackage -AllUsers
        # deprovisions the app too, which made this step fail afterwards.

        if ($PSCmdlet.ParameterSetName -eq "AllUsers") {

            $provisionedPackages = $allProvisionedPackages | Where-Object { $_.PackageName -like $appName }

            if ($provisionedPackages) {
                foreach ($package in $provisionedPackages) {
                    try {
                        Remove-AppxProvisionedPackage -Online -PackageName $package.PackageName -ErrorAction Stop | Out-Null
                        $appRemoved = $true
                        Write-Status -Status OK -Message "Removed $($package.DisplayName) (for new users)." -Indent 1
                    }
                    catch {
                        # Only a failure if it's actually still there.
                        if (Get-AppxProvisionedPackage -Online | Where-Object { $_.PackageName -eq $package.PackageName }) {
                            Write-Status -Status FAIL -Message "Failed to remove $($package.DisplayName) (for new users). Error: $($_.Exception.Message)" -Indent 1
                        }
                        else {
                            Write-Status -Status OK -Message "$($package.DisplayName) is no longer provisioned." -Indent 1 -Detail
                        }
                    }
                }
            }
            else {
                Write-Status -Status OK -Message "Not provisioned." -Indent 1 -Detail
            }
        }

        # Installed packages (current user, or every user in AllUsers mode).

        $installedPackages = $allInstalledPackages | Where-Object { $_.Name -like $appName }

        if ($installedPackages) {
            foreach ($package in $installedPackages) {
                try {
                    Remove-AppxPackage -Package $package.PackageFullName @appxPackageArgs -ErrorAction Stop | Out-Null
                    $appRemoved = $true
                    Write-Status -Status OK -Message "Removed $($package.Name)." -Indent 1
                }
                catch {
                    # Removing one package can take a related one with it, so check again.
                    if (Get-AppxPackage -Name $package.Name @appxPackageArgs -ErrorAction SilentlyContinue | Where-Object { $_.PackageFullName -eq $package.PackageFullName }) {
                        Write-Status -Status FAIL -Message "Failed to remove $($package.Name). Error: $($_.Exception.Message)" -Indent 1
                    }
                    else {
                        Write-Status -Status OK -Message "$($package.Name) is no longer installed." -Indent 1 -Detail
                    }
                }
            }
        }
        else {
            Write-Status -Status OK -Message "Not installed." -Indent 1 -Detail
        }

        # Count each app once, even if it was removed for new users and installed users.
        if ($appRemoved) {
            $removedCount++
        }
    }

    if ($removedCount -eq 0) {
        Write-Status -Status OK -Message "Nothing to remove." -Indent 1
    }
    else {
        Write-Status -Status OK -Message "$removedCount apps removed." -Indent 1
    }
}

function Remove-OneDrive {
    [CmdletBinding(DefaultParameterSetName = 'CurrentUser')]
    param (

        [Parameter(ParameterSetName = 'AllUsers',
            Mandatory = $true,
            HelpMessage = "Search the HKCU hives for OneDrive installations.")]
        [switch]$AllUsers
    )

    # Sanity check
    $mode = $PSCmdlet.ParameterSetName
    if ([string]::IsNullOrEmpty($mode)) {
        Write-Status -Status FAIL -Message "Unexpected parameter conditions." -Indent 1
        return
    }

    Write-Status -Status ACTION -Message "Removing OneDrive..."

    $oneDriveFound = $false

    $oneDriveInstallations = @(
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\OneDriveSetup.exe",
        "HKCU:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\OneDriveSetup.exe",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\OneDriveSetup.exe",
        "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\OneDriveSetup.exe"
    ) | Sort-Object -Unique

    switch ($PSCmdlet.ParameterSetName) {
        { $_ -eq "CurrentUser" -or $_ -eq "AllUsers" } {

            $mode = $_

            $uninstallActionBlock = {

                $currentRegistryPath = $_

                if ([string]::IsNullOrWhiteSpace($currentRegistryPath)) {
                    return
                }

                $uninstallString = $null

                try {
                    $uninstallString = Get-ItemPropertyValue -Path $currentRegistryPath -Name "UninstallString" -ErrorAction SilentlyContinue

                    if ($uninstallString) {
                        Write-Status -Status ACTION -Message "Running the OneDrive uninstaller..." -Indent 1
                        Write-Status -Status INFO -Message $uninstallString -Indent 1 -Detail
                        $argList = "/c `"$uninstallString`""
                        Start-Process cmd -ArgumentList $argList -Wait -ErrorAction Stop
                        Write-Status -Status OK -Message "OneDrive uninstaller finished." -Indent 1
                    }
                }
                catch {
                    Write-Status -Status FAIL -Message $_.Exception.Message -Indent 1
                }
            }

            $currentUserOneDriveInstallations = $oneDriveInstallations | Where-Object { $_ -match "^HKCU:" -and (Test-Path -Path $_) }

            if ($currentUserOneDriveInstallations) {
                $oneDriveFound = $true
                Write-Status -Status INFO -Message "OneDrive found for the current user." -Indent 1
                $currentUserOneDriveInstallations | ForEach-Object -Process $uninstallActionBlock
            }
            else {
                Write-Status -Status OK -Message "Not installed for the current user." -Indent 1 -Detail
            }

            if ($mode -eq "AllUsers") {

                # First check for HKLM, run the uninstallers.
                # Then check other user profiles for OneDrive entries and notify if found.

                $localMachineOneDriveInstallations = $oneDriveInstallations | Where-Object { $_ -match "^HKLM:" -and (Test-Path -Path $_) }

                if ($localMachineOneDriveInstallations) {
                    $oneDriveFound = $true
                    Write-Status -Status INFO -Message "OneDrive found (machine-wide)." -Indent 1
                    $localMachineOneDriveInstallations | ForEach-Object -Process $uninstallActionBlock
                }
                else {
                    Write-Status -Status OK -Message "Not installed machine-wide." -Indent 1 -Detail
                }

                $oneDriveHKCUPathsToCheck = $oneDriveInstallations | Where-Object { $_ -match "^HKCU:" }

                if ($oneDriveHKCUPathsToCheck) {

                    Write-Status -Status ACTION -Message "Checking other user profiles..." -Indent 1 -Detail

                    $foundOneDriveForOthers = $false

                    try {

                        $profileList = Get-ProfileList

                        if ($null -eq $profileList -or $profileList.Count -eq 0) {
                            Write-Status -Status FAIL -Message "AllUsers mode failed: No sids were returned during the lookup." -Indent 1
                            return
                        }

                        $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
                        $otherUserProfiles = $profileList | Where-Object { $_.SID -ne $currentSid }

                        foreach ($p in $otherUserProfiles) {

                            $sid = $p.SID
                            $profilePath = $p.ProfileImagePath
                            $userHiveLoaded = $false

                            try {
                                # Mount the registry hive if the user is not logged in
                                if (!(Test-Path -Path "Registry::HKU\$sid")) {

                                    $userRegHivePath = Join-Path $profilePath "NTUSER.dat"

                                    if (!(Test-Path -Path $userRegHivePath -PathType Leaf)) {
                                        throw "Path not found: $userRegHivePath"
                                    }

                                    if (Get-UserRegistryHive -Load -HiveName HKU\$sid -HivePath $userRegHivePath) {
                                        $userHiveLoaded = $true
                                    }
                                    else {
                                        throw "Unable to load registry hive for SID ($sid). Error: $($_.Exception.Message)"
                                    }
                                }

                                foreach ($path in $oneDriveHKCUPathsToCheck) {

                                    $targetHKUPath = $path -replace "^HKCU:", "Registry::HKU\$sid"

                                    if (Test-Path -Path $targetHKUPath) {

                                        $userIdentifier = $sid
                                        try {
                                            $sidObject = [System.Security.Principal.SecurityIdentifier]::new($sid)
                                            $ntAccount = $sidObject.Translate([System.Security.Principal.NTAccount])
                                            $userIdentifier = $ntAccount.Value
                                        }
                                        catch [System.Security.Principal.IdentityNotMappedException] {
                                            # Unable to map sid to NT account. Just catch but don't do anything.
                                        }
                                        catch {
                                            Write-Status -Status WARN -Message "Unexpected error translating SID ($sid): $($_.Exception.Message)" -Indent 1
                                        }

                                        $foundOneDriveForOthers = $true
                                        $oneDriveFound = $true
                                        Write-Status -Status WARN -Message "OneDrive detected for user: $userIdentifier" -Indent 1
                                    }
                                }
                            }
                            catch {
                                Write-Status -Status FAIL -Message $_.Exception.Message -Indent 1
                                continue
                            }
                            finally {
                                if ($userHiveLoaded) {
                                    $null = Get-UserRegistryHive -Unload -HiveName HKU\$sid
                                }
                            }
                        }

                        if ($foundOneDriveForOthers) {
                            Write-Status -Status WARN -Message "You will need to run this script in the other user contexts to remove OneDrive fully." -Indent 1
                        }
                        else {
                            Write-Status -Status OK -Message "Not installed for other users." -Indent 1 -Detail
                        }
                    }
                    catch {
                        Write-Status -Status FAIL -Message "An error occurred during the OneDrive check: $($_.Exception.Message)" -Indent 1
                    }

                # Stop OneDrive installing for new users.

                $defaultUserRunPath = "Registry::HKU\TempDefault\Software\Microsoft\Windows\CurrentVersion\Run"
                $defaultHiveLoaded = $false

                try {
                    if (Get-UserRegistryHive -Load -HiveName HKU\TempDefault -HivePath (Join-Path $env:SystemDrive "Users\Default\NTUSER.DAT")) {
                        $defaultHiveLoaded = $true

                        if (Get-ItemProperty -Path $defaultUserRunPath -Name "OneDriveSetup" -ErrorAction SilentlyContinue) {
                            Remove-ItemProperty -Path $defaultUserRunPath -Name "OneDriveSetup" -Force -ErrorAction Stop
                            $oneDriveFound = $true
                            Write-Status -Status OK -Message "Removed OneDrive setup for new users." -Indent 1
                        }
                        else {
                            Write-Status -Status OK -Message "OneDrive setup is not configured for new users." -Indent 1 -Detail
                        }
                    }
                }
                catch {
                    Write-Status -Status FAIL -Message "Failed to remove OneDrive setup for new users. Error: $($_.Exception.Message)" -Indent 1
                }
                finally {
                    if ($defaultHiveLoaded) {
                        $null = Get-UserRegistryHive -Unload -HiveName HKU\TempDefault
                    }
                }
                }
            }

            if (!$oneDriveFound) {
                Write-Status -Status OK -Message "OneDrive is not installed." -Indent 1
            }
        }
        default {
            Write-Status -Status FAIL -Message "Unexpected parameter conditions." -Indent 1
            return
        }
    }
}
