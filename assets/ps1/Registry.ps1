function Import-RegKeys {
    [CmdletBinding(DefaultParameterSetName = 'CurrentUser')]
    param (
        [Parameter(Mandatory = $true)]
        [System.IO.FileInfo[]]$KeyArray,

        [Parameter(ParameterSetName = 'AllUsers',
            Mandatory = $false,
            HelpMessage = "Apply settings to all existing user accounts (excluding Default).")]
        [switch]$AllUsers
    )

    # Sanity check that the required variables etc are definitely in the desired state.

    if ($global:g_RegistryTweaksEnabled -eq $false) {
        Write-Status -Status WARN -Message "Registry import command was called when registry tweaks are disabled. Skipping." -Indent 1
        return
    }

    $validKeys = $KeyArray | Where-Object { $_.Name -match "\.reg$" }

    if (!($validKeys)) {
        Write-Status -Status WARN "There we no valid .reg files provided to import." -Indent 1
        return
    }

    switch ($PSCmdlet.ParameterSetName) {
        "AllUsers" {
            $profileList = Get-ProfileList

            if ($null -eq $profileList -or $profileList.Count -eq 0) {
                Write-Status -Status FAIL -Message "AllUsers mode failed: No sids were returned during the lookup." -Indent 1
                return
            }

            foreach ($p in $profileList) {
                # Try block primarily so we can have a "finally" to unload registry hives if necessary.
                try {
                    $sid = $p.SID
                    $profilePath = $p.ProfileImagePath

                    $userHiveLoaded = $false
                    $userName = Split-Path -Path $profilePath -Leaf
                    $appliedCount = 0

                    Write-Status -Status ACTION -Message "Processing user: $userName ($sid)" -Indent 1 -Detail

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

                    foreach ($key in $validKeys) {
                        $originalFilePath = $key.FullName
                        $tempFilePath = $null
                        $importFile = $originalFilePath

                        try {

                            $originalContent = Get-Content -Path $originalFilePath -Raw -Encoding Unicode -ErrorAction Stop
                            $modifiedContent = $originalContent -replace "(?im)^\[HKEY_CURRENT_USER", "[HKEY_USERS\$sid"

                            if ($originalContent -ne $modifiedContent) {
                                $tempFilePath = Join-Path $env:TEMP "W11Tweaks_$([guid]::NewGuid()).reg"
                                Set-Content -Path $tempFilePath -Value $modifiedContent -Encoding Unicode -ErrorAction Stop
                                $importFile = $tempFilePath
                            }

                            $result = reg import "$importFile" 2>&1

                            if ($LASTEXITCODE -ne 0) {
                                throw "$($key.Name): $($result -replace '^ERROR:\s*', '')"
                            }
                            else {
                                $appliedCount++
                                Write-Status -Status OK -Message "$($key.Name)" -Indent 1 -Detail
                            }
                        }
                        catch {
                            Write-Status -Status FAIL -Message "$userName - $($_.Exception.Message)" -Indent 1
                            continue
                        }
                        finally {
                            if ($null -ne $tempFilePath -and (Test-Path -Path $tempFilePath)) {
                                Remove-Item -Path $tempFilePath -Force -ErrorAction SilentlyContinue
                            }
                        }
                    }

                    Write-RegSummary -Applied $appliedCount -Total @($validKeys).Count -UserName $userName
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
        }

        "CurrentUser" {

            $appliedCount = 0

            foreach ($key in $validKeys) {

                try {

                    $result = reg import "$($key.FullName)" 2>&1

                    if ($LASTEXITCODE -ne 0) {
                        Write-Status -Status FAIL -Message "$($key.Name): $($result -replace '^ERROR:\s*', '')" -Indent 1
                    }
                    else {
                        $appliedCount++
                        Write-Status -Status OK -Message "$($key.Name)" -Indent 1 -Detail
                    }
                }
                catch {
                    Write-Status -Status FAIL -Message "$($key.Name): An error occurred during the import process: $($_.Exception.Message) " -Indent 1
                }
            }

            Write-RegSummary -Applied $appliedCount -Total @($validKeys).Count
        }
        default {
            Write-Status -Status FAIL -Message "Unexpected ParameterSet. Unable to continue." -Indent 1
            return
        }
    }
}

function Write-RegSummary {
    param (
        [int]$Applied,
        [int]$Total,
        [string]$UserName
    )

    $prefix = if ($UserName) { "${UserName}: " } else { "" }
    $action = if ($global:g_RestoreDefaults) { "settings restored to default" } else { "tweaks applied" }

    if ($Applied -eq $Total) {
        Write-Status -Status OK -Message "$prefix$Total $action." -Indent 1
    }
    else {
        Write-Status -Status WARN -Message "$prefix$Applied of $Total $action." -Indent 1
    }
}

function Invoke-RegistryTweaks {
    param (
        [switch]$Defaults
    )

    if ($Defaults) {
        Write-Status -Status ACTION -Message "Restoring registry defaults..."
        $regFolder = "assets\reg-defaults"
    }
    else {
        Write-Status -Status ACTION -Message "Applying registry tweaks..."
        $regFolder = "assets\reg"
    }

    $keyArray = Get-ChildItem -Path (Join-Path $global:g_scriptParentDir $regFolder) -Include *.reg -Recurse -ErrorAction SilentlyContinue
    $userArgs = Get-UserScopeArgs

    Import-RegKeys -KeyArray $keyArray @userArgs
}

function Test-RegDefaults {
    # Every tweak needs a matching file in reg-defaults.

    $regPath = Join-Path $global:g_scriptParentDir "assets\reg"
    $defaultsPath = Join-Path $global:g_scriptParentDir "assets\reg-defaults"

    Get-ChildItem -Path $regPath -Filter *.reg -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
        $relativePath = $_.FullName.Substring($regPath.Length).TrimStart('\')
        if (!(Test-Path -LiteralPath (Join-Path $defaultsPath $relativePath) -PathType Leaf)) {
            Write-Status -Status WARN -Message "No default file for $relativePath. It won't be restored by -RestoreDefaults." -Indent 1
        }
    }
}

function Get-ProfileList {

    $excludedProfiles = @(
        "WSIAccount"
    )

    try {
        $profileList = Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList" -ErrorAction Stop
        if ($null -eq $profileList) {
            return @()
        }
    }
    catch {
        Write-Status -Status FAIL -Message "Unable to query user sids." -Indent 1
        return @()
    }

    $filteredProfiles = foreach ($p in $profileList) {

        $sid = $p.PSChildName
        $profilePath = $null

        try {
            $profilePath = $p.GetValue("ProfileImagePath", $null)
            if ($null -eq $profilePath) {
                continue
            }
        }
        catch {
            Write-Status -Status WARN -Message "Could not read ProfileImagePath for SID $sid. Error: $($_.Exception.Message)" -Indent 1
            continue
        }

        if ($sid -match "^(S-1-5-(18|19|20)|S-1-5-93-2-(1|2)|\.DEFAULT)$") {
            continue
        }


        if (!(Test-Path -Path $profilePath -PathType Container)) {
            continue
        }


        if ((Split-Path -Path $profilePath -Leaf) -in $excludedProfiles) {
            continue
        }

        [PSCustomObject]@{
            SID              = $sid
            ProfileImagePath = $profilePath
        }
    }

    if ($null -eq $filteredProfiles -or $filteredProfiles.Count -eq 0) {
        Write-Status -Status FAIL -Message "No sids were returned." -Indent 1
        return @()
    }

    return $filteredProfiles
}

function Get-AllUserSids {
    return Get-ProfileList | Select-Object -ExpandProperty SID
}

function Get-AllUserProfilePaths {
    return Get-ProfileList | Select-Object -ExpandProperty ProfileImagePath
}

function Get-UserRegistryHive {

    [CmdletBinding(DefaultParameterSetName = 'Load')]
    param (
        [Parameter(Mandatory = $true,
            ParameterSetName = 'Load',
            HelpMessage = "Loads the specified registry hive.")]
        [switch]$Load,

        [Parameter(Mandatory = $true,
            ParameterSetName = 'Load',
            HelpMessage = "The temporary name to assign the loaded hive under HKU (e.g., TempDefault).")]
        [ValidateNotNullOrEmpty()]
        [string]$HivePath,

        [Parameter(Mandatory = $true,
            ParameterSetName = 'Unload',
            HelpMessage = "Unloads the specified registry hive.")]
        [switch]$Unload,

        [Parameter(Mandatory = $true,
            HelpMessage = "The temporary name to assign the loaded hive under HKU (e.g., TempDefault).")]
        [ValidateNotNullOrEmpty()]
        [string]$HiveName
    )

    if ($HiveName -notmatch "^HKU\\") {
        Write-Status -Status FAIL -Message "Hive name must match HKU\" -Indent 1
        return $false
    }

    # Sanity check
    $mode = $PSCmdlet.ParameterSetName
    if ([string]::IsNullOrWhiteSpace($mode)) {
        Write-Status -Status FAIL -Message "Unexpected parameter conditions." -Indent 1
        return
    }

    $registryHivePath = "Registry::$HiveName"

    switch ($mode) {
        "Load" {
            # Check if already loaded.
            if (Test-Path -Path $registryHivePath) {
                return $true
            }

            # Check if source hive file exists.
            if (!(Test-Path -Path $HivePath -PathType Leaf)) {
                Write-Status -Status FAIL -Message "Path not found: $HivePath" -Indent 1
                return $false
            }

            try {
                $null = reg load $HiveName "$HivePath" 2>&1
                if ($LASTEXITCODE -ne 0) {
                    throw "Unable to load the Default user's registry hive."
                }
                return $true
            }
            catch {
                Write-Status -Status FAIL -Message $_.Exception.Message -Indent 1
                return $false
            }
        }
        "Unload" {
            try {

                if (!(Test-Path -Path $registryHivePath)) {
                    return $true
                }

                Wait-RegeditExit

                [System.GC]::Collect()
                $null = reg unload $HiveName 2>&1

                if ($LASTEXITCODE -ne 0) {
                    throw "Unable to unload the Default user's registry hive."
                }
                return $true
            }
            catch {
                Write-Status -Status FAIL -Message $_.Exception.Message -Indent 1
                return $false
            }
        }
        Default {
            return $false
        }
    }
}
