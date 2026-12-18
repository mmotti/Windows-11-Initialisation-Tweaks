<#
.SYNOPSIS
    Downloads Windows 11 Initialisation Tweaks, runs it, then deletes the downloaded files.

.DESCRIPTION
    Run from an elevated or standard PowerShell window:

        irm https://raw.githubusercontent.com/mmotti/Windows-11-Initialisation-Tweaks/main/Launch.ps1 | iex

    To pass switches to Run.ps1 (see the README for the full list):

        & ([scriptblock]::Create((irm https://raw.githubusercontent.com/mmotti/Windows-11-Initialisation-Tweaks/main/Launch.ps1))) -Tweaks -AllUsers

    What it does:
      1. Downloads the repository to a new folder in %TEMP%.
      2. Runs Run.ps1 from there (a menu appears when no switches are given).
         If this window isn't elevated, Run.ps1 opens in a new administrator window.
      3. Deletes the folder, including LGPO.exe, whether the run succeeded or not.

.LINK
    https://github.com/mmotti/Windows-11-Initialisation-Tweaks
#>

[CmdletBinding()]
param(
    # Passed straight to Run.ps1.
    [switch]$Tweaks,
    [switch]$Debloat,
    [switch]$KeepOneDrive,
    [switch]$RestoreDefaults,
    [switch]$AllUsers,
    [switch]$NoWait
)

$repoName = "Windows-11-Initialisation-Tweaks"
$branch = "main"
$zipUrl = "https://github.com/mmotti/$repoName/archive/refs/heads/$branch.zip"

$runArgs = @($PSBoundParameters.Keys | Where-Object { $_ -ne 'NoWait' -and $PSBoundParameters[$_] -is [switch] -and $PSBoundParameters[$_].IsPresent } | ForEach-Object { "-$_" })

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# Clear up after any previous launch that was closed early.
Get-ChildItem -Path $env:TEMP -Filter "W11TweaksLauncher_*" -Directory -Force -ErrorAction SilentlyContinue |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

$workPath = Join-Path $env:TEMP "W11TweaksLauncher_$([guid]::NewGuid().ToString('N'))"

try {
    # DOWNLOAD

    Write-Host "Downloading $repoName ($branch)..." -ForegroundColor Cyan

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'

    $null = New-Item -Path $workPath -ItemType Directory -Force -ErrorAction Stop
    $zipPath = Join-Path $workPath "$repoName.zip"

    Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -UseBasicParsing -ErrorAction Stop
    Expand-Archive -Path $zipPath -DestinationPath $workPath -Force -ErrorAction Stop
    Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue

    $runPath = Get-ChildItem -Path $workPath -Filter "Run.ps1" -File -Recurse -Depth 1 -ErrorAction Stop | Select-Object -First 1

    if (!$runPath) {
        throw "Run.ps1 was not found in the download."
    }

    # RUN

    if ($isAdmin) {
        # -NoWait so we can clean up before pausing.
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $runPath.FullName @runArgs -NoWait
    }
    else {
        # New admin window. Wait for it to close so we can clean up afterwards.
        # Run.ps1 pauses at the end there (unless -NoWait) so the results can be read.
        Write-Host "Opening Run.ps1 in an administrator window..." -ForegroundColor Cyan

        $elevatedArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$($runPath.FullName)`"") + $runArgs

        if ($NoWait) {
            $elevatedArgs += "-NoWait"
        }

        try {
            Start-Process -FilePath "powershell.exe" -ArgumentList $elevatedArgs -Verb RunAs -Wait -ErrorAction Stop
        }
        catch {
            throw "Administrator rights are required. $($_.Exception.Message)"
        }
    }
}
catch {
    Write-Host "[FAIL] $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    # CLEAN UP
    # A few retries in case AV is still holding a file.

    for ($attempt = 1; $attempt -le 5 -and (Test-Path -LiteralPath $workPath); $attempt++) {
        Remove-Item -LiteralPath $workPath -Recurse -Force -ErrorAction SilentlyContinue

        if (Test-Path -LiteralPath $workPath) {
            Start-Sleep -Seconds 1
        }
    }

    if (Test-Path -LiteralPath $workPath) {
        Write-Host "[WARN] Unable to delete $workPath. It will be removed the next time the launcher runs." -ForegroundColor Yellow
    }
    else {
        Write-Host "[OK] Downloaded files removed." -ForegroundColor Green
    }

    # The admin window has already paused, so only pause here when Run.ps1 ran in this window.
    if ($isAdmin -and !$NoWait) {
        Write-Host
        Write-Host "Press any key to continue..."
        $null = $host.UI.RawUI.ReadKey("NoEcho, IncludeKeyDown")
    }
}
