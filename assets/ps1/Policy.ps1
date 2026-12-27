function Write-HomeEditionNotice {
    $policyFile = Join-Path $global:g_scriptParentDir "assets\txt\policies.txt"
    $policyCount = @(Get-Content -Path $policyFile -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*(Computer|User)\s*$' }).Count

    Write-Host
    Write-Status -Status WARN -Message "Windows 11 Home is not officially supported."
    Write-Status -Status WARN -Message "Home can't apply Group Policy, so the $policyCount AI and privacy policies (marked GP in the README) will be skipped. The other registry tweaks and debloat still apply."
}

function Get-Lgpo {
    # Downloads LGPO.exe to bin if it's not already there.
    # Returns $null if it can't be downloaded or isn't signed by Microsoft.

    $binPath = Join-Path $global:g_scriptParentDir "bin"
    $lgpoPath = Join-Path $binPath "LGPO.exe"

    if (Test-Path -Path $lgpoPath -PathType Leaf) {
        Write-Status -Status INFO -Message "Using $lgpoPath" -Indent 1 -Detail
    }
    else {
        $tempPath = Join-Path $env:TEMP "W11Tweaks_LGPO_$([guid]::NewGuid())"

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
                # Read-only script folder (e.g. Sandbox). Run.ps1 removes it at the end.
                $lgpoPath = $downloadedPath
                $global:g_LgpoTempPath = $tempPath
                Write-Status -Status INFO -Message "The bin folder is read-only. Using LGPO.exe from $lgpoPath for this run." -Indent 1 -Detail
            }
        }
        catch {
            Write-Status -Status WARN -Message "Unable to download LGPO.exe. Error: $($_.Exception.Message)" -Indent 1
            return $null
        }
        finally {
            if ($global:g_LgpoTempPath -ne $tempPath) {
                Remove-Item -Path $tempPath -Recurse -Force -ErrorAction SilentlyContinue
            }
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
    # -Clear sets the policies back to Not Configured.
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$PolicyFile,

        [switch]$Clear
    )

    if ($Clear) {
        Write-Status -Status ACTION -Message "Setting Group Policy settings back to Not Configured..."
    }
    else {
        Write-Status -Status ACTION -Message "Applying Group Policy settings..."
    }

    if (!(Test-Path -Path $PolicyFile -PathType Leaf)) {
        Write-Status -Status FAIL -Message "Policy file not found: $PolicyFile" -Indent 1
        return
    }

    # Descriptions come from the comment above each policy.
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

    $importFile = $PolicyFile

    try {
        if ($Clear) {
            $importFile = Join-Path $env:TEMP "W11Tweaks_$([guid]::NewGuid()).txt"
            Set-Content -Path $importFile -Value ($lines -replace '^\s*(DWORD|SZ):.*$', 'CLEAR') -ErrorAction Stop
        }

        $result = & $lgpo /t $importFile 2>&1
        $lgpoExitCode = $LASTEXITCODE
    }
    catch {
        Write-Status -Status FAIL -Message "Unable to prepare the Group Policy settings. Error: $($_.Exception.Message)" -Indent 1
        return
    }
    finally {
        if ($Clear -and (Test-Path -Path $importFile)) {
            Remove-Item -Path $importFile -Force -ErrorAction SilentlyContinue
        }
    }

    if ($lgpoExitCode -ne 0) {
        Write-Status -Status FAIL -Message "LGPO failed to apply the policies: $($result -join ' ')" -Indent 1
        return
    }

    foreach ($description in $descriptions) {
        Write-Status -Status OK -Message $description -Indent 1 -Detail
    }

    if ($Clear) {
        Write-Status -Status OK -Message "$(@($descriptions).Count) policies set to Not Configured." -Indent 1
    }
    else {
        Write-Status -Status OK -Message "$(@($descriptions).Count) policies applied." -Indent 1
    }

    Write-Status -Status ACTION -Message "Refreshing Group Policy. This can take a minute..." -Indent 1
    $null = gpupdate.exe /force 2>&1

    if ($LASTEXITCODE -eq 0) {
        Write-Status -Status OK -Message "Group Policy refreshed." -Indent 1
    }
    else {
        Write-Status -Status WARN -Message "gpupdate returned exit code $LASTEXITCODE. Policies will apply at the next refresh or restart." -Indent 1
    }
}
