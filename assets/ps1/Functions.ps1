$script:BackedUpRegistryValues = @{}

function Test-IsAdminElevated {
    return ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::
        GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")
}

function Test-IsInteractiveUser {
    # Check that the script is running in the logged-in user's context.
    # After elevation as a standard user there's a chance that the script will
    # be running under an admin's context instead of the user.

    # Compare the owner of the explorer process running in this script's session 
    # against the account that is running the script.

    # The account (SID) this script is running as.
    $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

    # The session this script is running in. Elevation keeps the same session, so the
    # Explorer in this session belongs to the person at the screen.
    $sessionId = (Get-Process -Id $PID).SessionId

    # Find Explorer in this session only (ignores other users' sessions on the same PC).
    $explorer = Get-CimInstance -ClassName Win32_Process `
        -Filter "Name = 'explorer.exe' AND SessionId = $sessionId" -ErrorAction SilentlyContinue |
        Select-Object -First 1

    # No Explorer running (e.g. Windows Sandbox at logon), so nothing to compare.
    if (!$explorer) {
        return $true
    }

    # The account that owns Explorer, i.e. the signed-in user.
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

    if ($global:g_BackupsEnabled -eq $true -and !(Test-Path $global:g_BackupDirectory)) {
        Write-Status -Status FAIL -Message "Backup path does not exist: $global:g_BackupDirectory" -Indent 1
        $global:g_RegistryTweaksEnabled = $false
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
                                $tempFilePath = Join-Path $env:TEMP "$([guid]::NewGuid()).reg"
                                Set-Content -Path $tempFilePath -Value $modifiedContent -Encoding Unicode -ErrorAction Stop
                                $importFile = $tempFilePath
                            }

                            if ($global:g_BackupsEnabled -eq $true) {
                                if (!(Export-RegKeys -KeyPath $importFile -BackupName "$userName-$($key.BaseName)")) {
                                    throw "$($key.Name): Failed to create registry backup."
                                }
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

                    if ($global:g_BackupsEnabled -eq $true) {
                        if (!(Export-RegKeys -KeyPath $key.FullName -BackupName $key.BaseName)) {
                            Write-Status -Status FAIL -Message "$($key.Name): Failed to create registry backup." -Indent 1
                            continue
                        }
                    }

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
    # One summary line per user for the registry tweaks (failures are listed above it).
    param (
        [int]$Applied,
        [int]$Total,
        [string]$UserName
    )

    $prefix = if ($UserName) { "${UserName}: " } else { "" }

    if ($Applied -eq $Total) {
        Write-Status -Status OK -Message "$prefix$Total tweaks applied." -Indent 1
    }
    else {
        Write-Status -Status WARN -Message "$prefix$Applied of $Total tweaks applied." -Indent 1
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

    # Query provisioned packages once rather than once per app (each query is slow).
    $allProvisionedPackages = @()
    if ($PSCmdlet.ParameterSetName -eq "AllUsers") {
        $allProvisionedPackages = @(Get-AppxProvisionedPackage -Online)
    }

    $debloatConfigContent | ForEach-Object {

        # Add the wildcards to our trimmed strings.
        $appName = "*$_*"

        Write-Status -Status ACTION -Message "Processing: $appName" -Indent 1 -Detail

        # Remove installed packages (current user, or every user in AllUsers mode).

        if ($PSCmdlet.ParameterSetName -in ("CurrentUser", "AllUsers")) {

            $installedPackages = Get-AppxPackage -Name $appName @appxPackageArgs -ErrorAction SilentlyContinue

            if ($installedPackages) {
                foreach ($package in $installedPackages) {
                    try {
                        Remove-AppxPackage -Package $package.PackageFullName @appxPackageArgs -ErrorAction Stop | Out-Null
                        $removedCount++
                        Write-Status -Status OK -Message "Removed $($package.Name)." -Indent 1
                    }
                    catch {
                        Write-Status -Status FAIL -Message "Failed to remove $($package.Name). Error: $($_.Exception.Message)" -Indent 1
                    }
                }
            }
            else {
                Write-Status -Status OK -Message "Not installed." -Indent 1 -Detail
            }
        }

        # Only remove provisioned packages (for new users) when running in AllUsers mode.

        if ($PSCmdlet.ParameterSetName -eq "AllUsers") {

            $provisionedPackages = $allProvisionedPackages | Where-Object { $_.PackageName -like $appName }

            if ($provisionedPackages) {
                foreach ($package in $provisionedPackages) {
                    try {
                        Remove-AppxProvisionedPackage -Online -PackageName $package.PackageName -ErrorAction Stop | Out-Null
                        $removedCount++
                        Write-Status -Status OK -Message "Removed $($package.DisplayName) (for new users)." -Indent 1
                    }
                    catch {
                        Write-Status -Status FAIL -Message "Failed to remove $($package.DisplayName) (for new users). Error: $($_.Exception.Message)" -Indent 1
                    }
                }
            }
            else {
                Write-Status -Status OK -Message "Not provisioned." -Indent 1 -Detail
            }
        }
    }

    if ($removedCount -eq 0) {
        Write-Status -Status OK -Message "Nothing to remove." -Indent 1
    }
    else {
        Write-Status -Status OK -Message "$removedCount packages removed." -Indent 1
    }
}

function Export-RegKeys {
    # Backs up the current state of each value that a .reg file is about to change,
    # as a .reg file named <BackupName>.reg in the backup folder.
    # Values that don't exist yet are saved as deletions ("Name"=-), so restoring removes them.
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$KeyPath,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$BackupName
    )

    if ($global:g_BackupsEnabled -eq $false) {
        return $true
    }

    if (!(Test-Path -Path $global:g_BackupDirectory)) {
        return $false
    }

    try {
        $lines = Get-Content -Path $KeyPath -Encoding Unicode -ErrorAction Stop
        $backupLines = @()
        $currentKey = $null
        $valueCount = 0

        foreach ($line in $lines) {

            # [HKEY_...\Key] header ([-HKEY...] key deletions aren't used by the tweaks).
            if ($line -match '^\s*\[([^\-\]][^\]]*)\]\s*$') {
                $currentKey = $Matches[1]
                $backupLines += "", "[$currentKey]"
                continue
            }

            # "Name"=... or @=...
            if ($null -eq $currentKey -or $line -notmatch '^\s*("((?:[^"\\]|\\.)*)"|@)\s*=') {
                continue
            }

            $valueName = if ($Matches[1] -eq '@') { '' } else { $Matches[2] -replace '\\(.)', '$1' }
            $id = "$currentKey\$valueName".ToLowerInvariant()

            # Only keep the first backup of each value (the state before the script changed it).
            if ($script:BackedUpRegistryValues.ContainsKey($id)) {
                continue
            }
            $script:BackedUpRegistryValues[$id] = $true

            $backupLines += ConvertTo-RegValueLine -KeyPath $currentKey -ValueName $valueName
            $valueCount++
        }

        # Nothing new to back up (every value was already backed up by an earlier file).
        if ($valueCount -eq 0) {
            return $true
        }

        # Add a number if another .reg file has the same name (e.g. in a different folder).
        $backupFile = Join-Path $global:g_BackupDirectory "$BackupName.reg"
        $suffix = 2
        while (Test-Path -LiteralPath $backupFile) {
            $backupFile = Join-Path $global:g_BackupDirectory "${BackupName}_$suffix.reg"
            $suffix++
        }

        Set-Content -LiteralPath $backupFile -Value (@("Windows Registry Editor Version 5.00") + $backupLines + "") -Encoding Unicode -ErrorAction Stop
        return $true
    }
    catch {
        return $false
    }
}

function ConvertTo-RegValueLine {
    # Returns the current value as a .reg line, or a deletion line if it doesn't exist.
    param (
        [string]$KeyPath,
        [string]$ValueName
    )

    $name = if ($ValueName -eq '') { '@' } else { '"' + ($ValueName -replace '\\', '\\' -replace '"', '\"') + '"' }

    $hiveName, $subKey = $KeyPath -split '\\', 2
    $hive = switch ($hiveName) {
        'HKEY_CURRENT_USER' { [Microsoft.Win32.RegistryHive]::CurrentUser }
        'HKEY_LOCAL_MACHINE' { [Microsoft.Win32.RegistryHive]::LocalMachine }
        'HKEY_USERS' { [Microsoft.Win32.RegistryHive]::Users }
        'HKEY_CLASSES_ROOT' { [Microsoft.Win32.RegistryHive]::ClassesRoot }
        default { throw "Unsupported registry hive: $hiveName" }
    }

    $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, [Microsoft.Win32.RegistryView]::Registry64)
    $regKey = $baseKey.OpenSubKey($subKey)

    try {
        if ($null -eq $regKey -or $null -eq $regKey.GetValue($ValueName, $null, 'DoNotExpandEnvironmentNames')) {
            return "$name=-"
        }

        $kind = $regKey.GetValueKind($ValueName)
        $data = $regKey.GetValue($ValueName, $null, 'DoNotExpandEnvironmentNames')

        $toHex = { param([byte[]]$bytes) ($bytes | ForEach-Object { $_.ToString('x2') }) -join ',' }

        switch ($kind) {
            'String' { return "$name=`"$($data -replace '\\', '\\' -replace '"', '\"')`"" }
            'DWord' { return "$name=dword:$(([uint32]([int64]$data -band 4294967295)).ToString('x8'))" }
            'QWord' { return "$name=hex(b):$(& $toHex ([BitConverter]::GetBytes([int64]$data)))" }
            'Binary' { return "$name=hex:$(& $toHex $data)" }
            'ExpandString' { return "$name=hex(2):$(& $toHex ([Text.Encoding]::Unicode.GetBytes($data + [char]0)))" }
            'MultiString' { return "$name=hex(7):$(& $toHex ([Text.Encoding]::Unicode.GetBytes((($data -join [char]0) + [char]0 + [char]0))))" }
            default { return "$name=hex(0):$(& $toHex ([byte[]]$regKey.GetValue($ValueName)))" }
        }
    }
    finally {
        if ($regKey) { $regKey.Close() }
        $baseKey.Close()
    }
}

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

        # Detail lines are only shown when the script is run with -Verbose.
        [switch] $Detail
    )

    if ($Detail -and !$global:g_Verbose) {
        return
    }

    # Top-level actions start a new section.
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

function New-BackupDirectory {

    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$BackupPath
    )

    # Create the backup dir.

    if (!(Test-Path -Path $BackupPath)) {

        try {
            New-Item -Path $BackupPath -ItemType Directory -ErrorAction Stop | Out-Null
            Write-Status -Status OK -Message "Backups: $BackupPath" -Indent 1
        }
        catch {
            Write-Status -Status FAIL -Message "Unable to create path: `"$BackupPath`"." -Indent 1
            Write-Status -Status WARN -Message "Registry tweaks will be skipped." -Indent 1
            $global:g_RegistryTweaksEnabled = $false
        }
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

    # Used to print a single "not installed" line when there was nothing to do.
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

                # Stop OneDrive from being installed for new users (removes its setup entry from the Default user's hive).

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

function Get-UserRegistryHive {

    [CmdletBinding(DefaultParameterSetName = 'Load')] # Default set is Load
    param (
        # --- Parameter Set: Load ---
        [Parameter(Mandatory = $true,
            ParameterSetName = 'Load',
            HelpMessage = "Loads the specified registry hive.")]
        [switch]$Load,

        [Parameter(Mandatory = $true,
            ParameterSetName = 'Load',
            HelpMessage = "The temporary name to assign the loaded hive under HKU (e.g., TempDefault).")]
        [ValidateNotNullOrEmpty()]
        [string]$HivePath,

        # --- Parameter Set: Unload ---
        [Parameter(Mandatory = $true,
            ParameterSetName = 'Unload',
            HelpMessage = "Unloads the specified registry hive.")]
        [switch]$Unload,

        # --- Common Parameter (Available in BOTH sets) ---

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
        while ($true) {
            $result = Read-Host "[>>] Confirm that you are the only logged-in user (Y/N)"
            switch ($result) {
                { $_ -match "^\s*y(es)?\s*$" } {
                    return 1
                }
                { $_ -match "^\s*no?\s*$" } {
                    return 100
                }
                Default {
                    continue
                }
            }
        }
    }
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

function Update-Wallpaper {

    $SPI_SETDESKWALLPAPER = 0x0014
    $SPIF_UPDATEINIFILE = 0x01
    $SPIF_SENDCHANGE = 0x02

    return [User32]::SystemParametersInfo($SPI_SETDESKWALLPAPER, 0, [IntPtr]::Zero, $SPIF_UPDATEINIFILE -bor $SPIF_SENDCHANGE)
}

function Update-Desktop {

    Write-Status -Status ACTION "Waiting for Windows Desktop shell..." -Indent 1 -Detail

    # Give up after 30 seconds rather than waiting forever.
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

function Enable-MicrosoftUpdate {
    # Turns on Settings > Windows Update > Advanced options >
    # "Receive updates for other Microsoft products".
    # Two steps are needed: register the service (this enables the feature) and
    # set the registry value (this only makes the toggle in Settings show it).
    [CmdletBinding()]
    param ()

    # Microsoft Update's fixed service ID.
    $muServiceId = '7971f918-a847-4430-9279-4a52d1efe18d'
    # Where Settings reads the toggle's state from.
    $uxSettingsKey = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'

    Write-Status -Status ACTION -Message "Enabling updates for other Microsoft products..."

    # Register Microsoft Update with the Windows Update agent.
    try {
        $serviceManager = New-Object -ComObject Microsoft.Update.ServiceManager
        # Flags: 7 = allow pending registration (finishes later if offline) +
        # allow online registration + register with Automatic Updates.
        $null = $serviceManager.AddService2($muServiceId, 7, '')
        Write-Status -Status OK -Message "Microsoft Update service registered." -Indent 1 -Detail
    }
    catch {
        Write-Status -Status FAIL -Message "Failed to register Microsoft Update service. Error: $($_.Exception.Message)" -Indent 1
        # Stop here so the toggle isn't set to ON when nothing was registered.
        return
    }

    # Set the value Settings reads, so the toggle shows ON.
    # Settings picks this up next time it's opened.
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

function Get-Lgpo {
    # Returns the path to Microsoft's LGPO.exe (Security Compliance Toolkit) in the bin folder.
    # Downloads it there on first use and keeps it for later runs (and for restoring backups).
    # Returns $null if it can't be obtained or isn't signed by Microsoft.

    $binPath = Join-Path $global:g_scriptParentDir "bin"
    $lgpoPath = Join-Path $binPath "LGPO.exe"

    if (Test-Path -Path $lgpoPath -PathType Leaf) {
        Write-Status -Status INFO -Message "Using $lgpoPath" -Indent 1 -Detail
    }
    else {
        $tempPath = Join-Path $env:TEMP "LGPO_$([guid]::NewGuid())"

        try {
            Write-Status -Status ACTION -Message "Downloading LGPO.exe from Microsoft..." -Indent 1

            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            $ProgressPreference = 'SilentlyContinue'

            $null = New-Item -Path $tempPath -ItemType Directory -Force -ErrorAction Stop
            $zipPath = Join-Path $tempPath "LGPO.zip"
            Invoke-WebRequest -Uri "https://download.microsoft.com/download/8/5/C/85C25433-A1B0-4FFA-9429-7E023E7DA8D8/LGPO.zip" -OutFile $zipPath -UseBasicParsing -ErrorAction Stop
            Expand-Archive -Path $zipPath -DestinationPath $tempPath -Force -ErrorAction Stop

            $downloadedPath = (Get-ChildItem -Path $tempPath -Filter "LGPO.exe" -Recurse -File | Select-Object -First 1).FullName

            if (!$downloadedPath) {
                throw "LGPO.exe was not found in the download."
            }

            try {
                $null = New-Item -Path $binPath -ItemType Directory -Force -ErrorAction Stop
                Copy-Item -Path $downloadedPath -Destination $lgpoPath -Force -ErrorAction Stop
                Write-Status -Status OK -Message "LGPO.exe saved to $lgpoPath" -Indent 1 -Detail
            }
            catch {
                # The script folder is read-only (e.g. a read-only Windows Sandbox mapped folder).
                $lgpoPath = Join-Path $env:TEMP "LGPO.exe"
                Copy-Item -Path $downloadedPath -Destination $lgpoPath -Force -ErrorAction Stop
                Write-Status -Status INFO -Message "The bin folder is read-only. Using LGPO.exe from $lgpoPath for this run." -Indent 1 -Detail
            }
        }
        catch {
            Write-Status -Status WARN -Message "Unable to download LGPO.exe. Error: $($_.Exception.Message)" -Indent 1
            return $null
        }
        finally {
            Remove-Item -Path $tempPath -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    $signature = Get-AuthenticodeSignature -FilePath $lgpoPath

    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
        Write-Status -Status WARN -Message "$lgpoPath is not signed by Microsoft and will not be used." -Indent 1
        return $null
    }

    Write-Status -Status OK -Message "LGPO.exe ready (signed by Microsoft)." -Indent 1

    return $lgpoPath
}

function Import-Policies {
    # Applies the LGPO text file (assets\txt\policies.txt) to the local Group Policy with LGPO.exe.
    # LGPO /t merges these settings with any existing local policies.
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$PolicyFile
    )

    Write-Status -Status ACTION -Message "Applying Group Policy settings..."

    # Descriptions are the "; " comment lines directly above each Computer/User line.
    $lines = @(Get-Content -Path $PolicyFile)
    $descriptions = for ($i = 1; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*(Computer|User)\s*$' -and $lines[$i - 1] -match '^\s*;\s*(.+)$') {
            $Matches[1]
        }
    }

    $lgpo = Get-Lgpo

    if (!$lgpo) {
        Write-Status -Status FAIL -Message "LGPO.exe is unavailable. Group Policy settings were skipped. To run offline, place LGPO.exe in the bin folder." -Indent 1
        return
    }

    # Back up the current local Group Policy (see Restoring a Backup in the README).
    if ($global:g_BackupsEnabled -eq $true) {
        $null = & $lgpo /b $global:g_BackupDirectory /n "Local Group Policy" 2>&1

        if ($LASTEXITCODE -ne 0) {
            Write-Status -Status FAIL -Message "Failed to back up local Group Policy. Group Policy settings were skipped." -Indent 1
            return
        }

        Write-Status -Status OK -Message "Local Group Policy backed up." -Indent 1 -Detail

        # Save an undo file next to the backup: the same policies set back to Not Configured.
        # Undo with: LGPO.exe /t "<backup folder>\Undo Group Policy.txt" (see the README).
        try {
            $undoLines = @("; Undo file: sets each policy below back to Not Configured.") + ($lines -replace '^\s*(DWORD|SZ):.*$', 'CLEAR')
            Set-Content -Path (Join-Path $global:g_BackupDirectory "Undo Group Policy.txt") -Value $undoLines -ErrorAction Stop
        }
        catch {
            Write-Status -Status WARN -Message "Unable to save the Group Policy undo file. Error: $($_.Exception.Message)" -Indent 1
        }
    }

    $result = & $lgpo /t $PolicyFile 2>&1

    if ($LASTEXITCODE -ne 0) {
        Write-Status -Status FAIL -Message "LGPO failed to apply the policies: $($result -join ' ')" -Indent 1
        return
    }

    foreach ($description in $descriptions) {
        Write-Status -Status OK -Message $description -Indent 1 -Detail
    }

    Write-Status -Status OK -Message "$(@($descriptions).Count) policies applied." -Indent 1

    Write-Status -Status ACTION -Message "Refreshing Group Policy. This can take a minute..." -Indent 1
    $null = gpupdate.exe /force 2>&1

    if ($LASTEXITCODE -eq 0) {
        Write-Status -Status OK -Message "Group Policy refreshed." -Indent 1
    }
    else {
        Write-Status -Status WARN -Message "gpupdate returned exit code $LASTEXITCODE. Policies will apply at the next refresh or restart." -Indent 1
    }
}

function Restore-Backup {
    # Lists the backups by number and restores the chosen one:
    # imports its .reg files and applies its Group Policy undo file.

    $backupRoot = Join-Path $global:g_scriptParentDir "backups"
    # Newest first, by the date in the folder name (falls back to the folder's creation time).
    $backups = @(Get-ChildItem -Path $backupRoot -Directory -ErrorAction SilentlyContinue | Sort-Object -Descending -Property {
            $date = [datetime]::MinValue
            if ([datetime]::TryParseExact($_.Name, 'dd-MM-yy_HH-mm-ss', $null, 'None', [ref]$date)) { $date } else { $_.CreationTime }
        })

    Write-Status -Status ACTION -Message "Restoring a backup..."

    if ($backups.Count -eq 0) {
        Write-Status -Status WARN -Message "No backups found in $backupRoot" -Indent 1
        return
    }

    Write-Host
    for ($i = 0; $i -lt $backups.Count; $i++) {
        $name = $backups[$i].Name
        try {
            $name = [datetime]::ParseExact($name, 'dd-MM-yy_HH-mm-ss', $null).ToString('dd MMM yyyy  HH:mm:ss')
        }
        catch {
            # Not in the script's date format; show the folder name as it is.
        }
        Write-Host ("`t[{0}] {1}" -f ($i + 1), $name)
    }
    Write-Host

    $choice = Read-Host "Enter the number of the backup to restore (or press Enter to cancel)"

    if ($choice -notmatch '^\s*\d+\s*$' -or [int]$choice -lt 1 -or [int]$choice -gt $backups.Count) {
        Write-Status -Status INFO -Message "Restore cancelled." -Indent 1
        return
    }

    $backup = $backups[[int]$choice - 1]
    Write-Status -Status INFO -Message "Restoring: $($backup.FullName)" -Indent 1 -Detail

    # REGISTRY
    # Backups from -AllUsers runs contain HKEY_USERS\<SID> keys, so load any user hive that isn't loaded.

    $regFiles = @(Get-ChildItem -Path $backup.FullName -Filter *.reg -File)
    $restoredCount = 0

    if ($regFiles.Count -gt 0) {

        $profiles = Get-ProfileList
        $loadedHives = @()

        try {
            foreach ($regFile in $regFiles) {

                $content = Get-Content -LiteralPath $regFile.FullName -Raw -Encoding Unicode
                $sids = [regex]::Matches($content, '(?im)^\[HKEY_USERS\\(S-[\d-]+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique

                foreach ($sid in $sids) {
                    if (!(Test-Path -Path "Registry::HKU\$sid")) {
                        $userProfile = $profiles | Where-Object { $_.SID -eq $sid }
                        if ($userProfile -and (Get-UserRegistryHive -Load -HiveName HKU\$sid -HivePath (Join-Path $userProfile.ProfileImagePath "NTUSER.DAT"))) {
                            $loadedHives += $sid
                        }
                    }
                }

                $result = reg import $regFile.FullName 2>&1

                if ($LASTEXITCODE -eq 0) {
                    $restoredCount++
                    Write-Status -Status OK -Message $regFile.Name -Indent 1 -Detail
                }
                else {
                    Write-Status -Status FAIL -Message "$($regFile.Name): $($result -replace '^ERROR:\s*', '')" -Indent 1
                }
            }
        }
        finally {
            foreach ($sid in $loadedHives) {
                $null = Get-UserRegistryHive -Unload -HiveName HKU\$sid
            }
        }

        if ($restoredCount -eq $regFiles.Count) {
            Write-Status -Status OK -Message "$restoredCount registry backups restored." -Indent 1
        }
        else {
            Write-Status -Status WARN -Message "$restoredCount of $($regFiles.Count) registry backups restored." -Indent 1
        }
    }
    else {
        Write-Status -Status INFO -Message "No registry backups in this folder." -Indent 1
    }

    # GROUP POLICY

    $undoFile = Join-Path $backup.FullName "Undo Group Policy.txt"

    if (Test-Path -LiteralPath $undoFile -PathType Leaf) {

        $lgpo = Get-Lgpo

        if ($lgpo) {
            $result = & $lgpo /t $undoFile 2>&1

            if ($LASTEXITCODE -eq 0) {
                Write-Status -Status OK -Message "Group Policy settings set back to Not Configured." -Indent 1
                Write-Status -Status ACTION -Message "Refreshing Group Policy. This can take a minute..." -Indent 1
                $null = gpupdate.exe /force 2>&1
                Write-Status -Status OK -Message "Group Policy refreshed." -Indent 1
            }
            else {
                Write-Status -Status FAIL -Message "LGPO failed to undo the Group Policy settings: $($result -join ' ')" -Indent 1
            }
        }
        else {
            Write-Status -Status FAIL -Message "LGPO.exe is unavailable. Group Policy settings were not restored." -Indent 1
        }
    }
    else {
        Write-Status -Status INFO -Message "No Group Policy undo file in this folder." -Indent 1
    }

    Write-Status -Status INFO -Message "Sign out and back in (or restart) to finish restoring." -Indent 1
}

# ==================== SYSTEM UTILITIES ====================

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
