# Windows 11 Initialization Tweaks

![Demonstration](assets/img/demo030425.gif)

This PowerShell script helps streamline the setup of a fresh Windows 11 installation by applying various customization tweaks, privacy enhancements, and debloating options.

> [!WARNING]
> **`-Debloat` uninstalls OneDrive.** If you use OneDrive (including Desktop, Documents or Pictures backup), make sure your files are synced and set to *Always keep on this device* first, as online-only files can't be opened once it's removed. `-Restore` does not reinstall it. To debloat but keep OneDrive, add `-KeepOneDrive`.

**⚠️ Important:**
- This script modifies system settings.
- **Administrator elevation is required.**
- Use at your own risk.
- **Only Windows 11 Pro is officially supported.** Windows 11 Home may not work correctly, and the Group Policy settings (marked [`GP`](#features)) are skipped on Home.
- Backups are enabled by default (except in Windows Sandbox) and can be restored with [`-Restore`](#restoring-a-backup).
- Your theme and wallpaper are replaced, and clipboard history and Phone Link are turned off. See [Features](#features) for everything that changes.

## Features

Click a section to expand it. Items marked `GP` are applied as local Group Policy ([policies.txt](assets/txt/policies.txt)); they require Windows 11 Pro and are skipped on Home.

<details>
<summary><b>Taskbar &amp; Start</b></summary>

- Aligns the taskbar to the left
- Hides the Search and Copilot buttons
- Adds "End task" to the taskbar right-click menu
- Enables the modern Run dialog
- Enables "Show desktop" in the far right corner
- Shows the clock in the Notification Centre
- Turns off Start recommendations, tips and Store app suggestions
- Stops Windows tracking app launches to improve Start and search

</details>

<details>
<summary><b>File Explorer &amp; Desktop</b></summary>

- Shows file extensions and hidden files
- Opens File Explorer to This PC
- Hides recent files and frequent folders in Quick Access
- Hides sync provider (e.g. OneDrive) notifications
- Adds the This PC icon to the desktop and uses small desktop icons
- Applies the dark theme and matching wallpaper
- `GP` Turns off online search suggestions in File Explorer

</details>

<details>
<summary><b>AI &amp; Copilot</b></summary>

- `GP` Turns off Windows Copilot
- `GP` Turns off Recall, including snapshots and export
- `GP` Turns off Click to Do and the Settings agent
- `GP` Turns off Cocreator, Generative Fill and Image Creator in Paint
- Turns off "Search with AI" in the taskbar search box
- Turns off Copilot in Notepad

</details>

<details>
<summary><b>Privacy</b></summary>

- Turns off the advertising ID and tailored experiences
- Limits diagnostic data to required only
- Turns off "Improve inking and typing" and typing data collection
- Stops websites accessing your language list for locally relevant content
- Turns off clipboard history
- `GP` Turns off activity history

</details>

<details>
<summary><b>Suggestions &amp; Notifications</b></summary>

- Stops Windows silently installing suggested Store apps
- Turns off tips, the welcome experience and "Suggest ways to get the most out of Windows"
- Turns off suggested content in Settings, timeline suggestions and suggestion notifications
- Turns off Phone Link, mobile device access and mobile device suggestions
- `GP` Turns off Widgets, including on the lock screen

</details>

<details>
<summary><b>Lock Screen</b></summary>

- Turns off Windows Spotlight and "fun facts, tips and tricks"
- Hides notifications and the status (e.g. weather) widget

</details>

<details>
<summary><b>System</b></summary>

- Sets Windows Terminal as the default console
- Turns off Fast Startup
- Turns on long path support (removes the 260 character limit)
- Turns on updates for other Microsoft products
- Turns off Delivery Optimization (peer-to-peer update downloads)

</details>

<details>
<summary><b>Apps &amp; Cleanup</b></summary>

- Removes the apps listed in [debloat.txt](assets/txt/debloat.txt) (with [`-Debloat`](#debloating))
- Uninstalls OneDrive with `-Debloat` (skip with `-KeepOneDrive`; scope depends on the [mode](#how-modes-affect-actions))
- Removes the Microsoft Edge shortcut from the Public Desktop
- Applies Notepad settings: open files in a new window; word wrap, formatting, recent files, spell check and autocorrect on

</details>

## Prerequisites

*   Windows 11 Pro (Build 22000 or higher)
*   PowerShell 5.1 or higher
*   Administrator privileges
*   Internet access to download Microsoft's [LGPO.exe](https://www.microsoft.com/download/details.aspx?id=55319) on first run. It's saved to `bin` and reused (or place `LGPO.exe` in `bin` yourself to run offline)

## Installation

1.  Download the script files (ensure you have `Run.ps1` and the [assets](assets) folder in the same directory). You can clone the repository or download a ZIP archive.
2.  Open PowerShell **as Administrator**.
3.  Navigate to the script's directory using `cd`:
    ```powershell
    cd 'C:\path\to\your\script\directory'
    ```

## Usage

### Basic Execution (Applies to Current User)

This is the simplest way to run the script. It applies tweaks to the currently logged-in user profile.

```powershell
powershell -ExecutionPolicy Bypass -File ".\Run.ps1"
```

---

### Advanced Usage & Command-Line Options

You can modify the script's behavior using different modes and switches:

#### Script Modes

These options change the *scope* of where the tweaks are applied:

*   **`-AllUsers`**: Attempts to apply relevant settings (Registry HKCU tweaks, Debloating, Notepad settings, OneDrive removal) to **all existing user profiles** found on the system (excluding the Default profile). HKLM settings are applied normally.

*(If no mode switch is specified, the script defaults to applying settings only to the **Current User**.)*

#### Debloating

*   **`-Debloat`**: Removes the apps listed in [assets/txt/debloat.txt](assets/txt/debloat.txt) and **uninstalls OneDrive**. Combine this with `-AllUsers` to control the debloating scope.

    *   **Debloat for current user:**
        ```powershell
        powershell -ExecutionPolicy Bypass -File ".\Run.ps1" -Debloat
        ```
    *   **Debloat for all current users AND future users:**
        ```powershell
        powershell -ExecutionPolicy Bypass -File ".\Run.ps1" -AllUsers -Debloat
        ```
    *   **Debloat but keep OneDrive:**
        ```powershell
        powershell -ExecutionPolicy Bypass -File ".\Run.ps1" -Debloat -KeepOneDrive
        ```

#### Misc Options

*   **`-NoBackups`**: Disables backups. **Use with caution:** the run can't be undone with `-Restore`. (Backups are automatically disabled in Windows Sandbox).
    ```powershell
    powershell -ExecutionPolicy Bypass -File ".\Run.ps1" -NoBackups
    ```
*   **`-NoWait`**: Do not prompt to continue on script completion.
    ```powershell
    powershell -ExecutionPolicy Bypass -File ".\Run.ps1" -NoWait
    ```
*   **`-Restore`**: Restore a backup from a previous run. See [Restoring a Backup](#restoring-a-backup).
    ```powershell
    powershell -ExecutionPolicy Bypass -File ".\Run.ps1" -Restore
    ```
*   **`-Verbose`**: Show every individual change (each registry file, policy and app) instead of a summary.
    ```powershell
    powershell -ExecutionPolicy Bypass -File ".\Run.ps1" -Verbose
    ```

---

### Examples Combining Options

*   **Apply tweaks and debloat for ALL current users and remove provisioned apps for future users:**
    ```powershell
    powershell -ExecutionPolicy Bypass -File ".\Run.ps1" -AllUsers -Debloat
    ```

---

## How Modes Affect Actions

The `-AllUsers` mode changes how certain actions are performed compared to the default (Current User) mode:

| Action                | Default (Current User)                                                              | `-AllUsers`                                                                                                   |
| :-------------------- | :---------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------ |
| **Registry Tweaks**   | Applies HKCU keys to current user. Applies HKLM keys system-wide.                   | Converts HKCU keys and applies them to *each existing user's* profile. Applies HKLM keys system-wide.       |
| **Debloat** (`-Debloat`) | Uninstalls specified packages for the *current user*.                               | Uninstalls for *all users* AND removes *provisioned packages* (for new users).                                |
| **Notepad Settings**  | Copies [settings.dat](assets/dat//WindowsNotepad/settings.dat) to the *current user's* Notepad settings folder.              | Copies [settings.dat](assets/dat//WindowsNotepad/settings.dat) to *each existing user's* Notepad settings folder.                                      |
| **OneDrive Removal** (`-Debloat`) | Runs uninstallers found in *current user's* registry (HKCU).                        | Runs HKCU & HKLM uninstallers and stops OneDrive installing for *new users*. *Notifies* if OneDrive is detected in other user profiles (manual removal needed). |

**Note:** System-wide settings (like HKLM registry keys and Group Policy settings) are generally applied regardless of the chosen mode. The mode primarily dictates how user-specific settings (HKCU registry, user-installed apps, profile files) are handled.

---

## Usage with Windows Sandbox

You can easily use this script to initialize a Windows Sandbox environment on launch.

**Sample `.wsb` Configuration:**

```xml
<Configuration>
  <MappedFolders>
    <MappedFolder>
      <!-- Adjust HostFolder to where you downloaded the script -->
      <HostFolder>C:\Path\To\Your\Script\Directory</HostFolder>
      <!-- This is where it will appear inside the Sandbox -->
      <SandboxFolder>C:\Tweaks</SandboxFolder>
      <ReadOnly>true</ReadOnly> <!-- Optional: Mount as read-only -->
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <!-- Command to run the script inside the Sandbox -->
    <!-- Example: Run default tweaks and don't wait -->
    <Command>powershell.exe -ExecutionPolicy Bypass -File C:\Tweaks\Run.ps1 -NoWait</Command>
  </LogonCommand>
</Configuration>
```

Save this configuration as a `.wsb` file (e.g., `SandboxTweak.wsb`) and double-click it to launch a pre-configured Sandbox instance. Registry backups are automatically disabled when running inside the Sandbox.

---

## Important Notes

*   **Backups:** Before changing anything, the script saves the current value of each registry setting it changes (and the current local Group Policy) to a `backups` subfolder, unless `-NoBackups` is used or when run in Windows Sandbox. See [Restoring a Backup](#restoring-a-backup).
*   **Group Policy:** Settings in [assets/txt/policies.txt](assets/txt/policies.txt) (LGPO text format) are applied as local Group Policy using LGPO.exe, alongside any existing local policies. The current local policy is backed up to the same `backups` folder first. Skipped on Windows 11 Home.
*   **Explorer Restart:** The script temporarily stops `explorer.exe` to ensure certain settings (like taskbar alignment and icon sizes) apply correctly. It will restart Explorer automatically before finishing.
*   **New Users:** Group Policy settings apply to every user, including users created later. Other per-user tweaks are not applied to new users automatically: once a new user has signed in for the first time, run the script as that user, or run it as an administrator with `-AllUsers`.
*   **Compatibility:** While designed for Windows 11, some tweaks might work on Windows 10, but this is not tested or guaranteed.

### Restoring a Backup

Each run saves a backup in the `backups` folder (one folder per run, named with the date and time). To restore one, run:

```powershell
powershell -ExecutionPolicy Bypass -File ".\Run.ps1" -Restore
```

Choose a backup from the numbered list (newest first). The script then:

*   **Registry:** puts back each registry value the script changed, and removes values the script added.
*   **Group Policy:** sets the script's policies (those in [policies.txt](assets/txt/policies.txt)) back to *Not Configured*, using the `Undo Group Policy.txt` file in the backup. Your other local policies are left alone. If you had set any of these yourself before running the script, they will be Not Configured too.

Sign out and back in (or restart) afterwards.

Removed apps, the OneDrive uninstall, Notepad settings, the Public Desktop shortcut and the Microsoft Update setting are not restored.
