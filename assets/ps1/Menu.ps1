function Read-MenuChoice {
    # Returns the index of the choice, or -1 to quit.
    param (
        [string]$Prompt,
        [string[]]$Choices
    )

    Write-Host
    Write-Host $Prompt

    for ($i = 0; $i -lt $Choices.Count; $i++) {
        Write-Host ("  [{0}] {1}" -f ($i + 1), $Choices[$i])
    }

    Write-Host "  [Q] Quit"

    while ($true) {
        $answer = "$(Read-Host "Choose an option")".Trim()

        if ($answer -match '^[Qq]$') {
            return -1
        }

        if ($answer -match '^\d+$' -and [int]$answer -ge 1 -and [int]$answer -le $Choices.Count) {
            return [int]$answer - 1
        }

        Write-Status -Status WARN -Message "Enter a number from 1 to $($Choices.Count), or Q to quit." -Indent 1
    }
}

function Show-RunMenu {
    # Returns the same options as the switches, or $null if cancelled.
    param (
        [switch]$AllUsers
    )

    $options = @{
        Tweaks          = $false
        Debloat         = $false
        RemoveOneDrive  = $false
        RestoreDefaults = $false
        AllUsers        = $AllUsers.IsPresent
    }

    $action = Read-MenuChoice -Prompt "What would you like to do?" -Choices @(
        "Apply tweaks (registry and Group Policy settings)",
        "Debloat (remove apps)",
        "Apply tweaks and debloat",
        "Restore Windows defaults (undo the tweaks)"
    )

    switch ($action) {
        0 { $options.Tweaks = $true }
        1 { $options.Debloat = $true }
        2 { $options.Tweaks = $true; $options.Debloat = $true }
        3 { $options.RestoreDefaults = $true }
        default { return $null }
    }

    if (!$AllUsers) {
        $scope = Read-MenuChoice -Prompt "Who should this apply to?" -Choices @(
            "Current user only",
            "All users on this PC"
        )

        if ($scope -lt 0) {
            return $null
        }

        $options.AllUsers = $scope -eq 1
    }

    if ($options.Debloat) {
        Write-Host
        Write-Status -Status WARN -Message "Removing OneDrive: if you use it, make sure your files are synced and set to 'Always keep on this device' first."
        $answer = Read-Host "Remove OneDrive? (Y/N)"
        $options.RemoveOneDrive = $answer -match '^\s*y(es)?\s*$'
    }

    # Restore has its own confirmation.
    if (!$options.RestoreDefaults) {
        Write-Host
        $confirm = Read-Host "Start now? (Y/N)"

        if ($confirm -notmatch '^\s*y(es)?\s*$') {
            Write-Status -Status INFO -Message "Cancelled. Nothing was changed." -Indent 1
            return $null
        }
    }

    Write-Host
    return $options
}
