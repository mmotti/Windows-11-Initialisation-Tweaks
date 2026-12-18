# Windows 11 Initialization Tweaks

![Demonstration](assets/img/demo030425.gif)

This PowerShell script helps streamline the setup of a fresh Windows 11 installation by applying various customization tweaks, privacy enhancements, and debloating options.

**⚠️ Important:**
- This script modifies system settings.
- **Administrator elevation is required.**
- Use at your own risk.
- **Only Windows 11 Pro is officially supported.** Windows 11 Home may not work correctly, and Group Policy settings are skipped on Home.
- Backups are enabled by default (except in Windows Sandbox) and can be restored with [`-Restore`](#restoring-a-backup).

## Features

This script performs a range of actions, including:

*   **UI Customization:**
    *   Applies the Windows dark theme.
    *   Align taskbar: left.
    *   Hides Taskbar Search and Copilot buttons.
    *   Enables "Show Desktop" on the far right corner of the taskbar.
    *   Enables "Show Clock in Notification Centre".
    *   Adds "This PC" icon to the desktop and sets icons to small.
    *   Configures File Explorer (show hidden files/extensions, hide recent/frequent items, open to This PC).
    *   Enables "Use the modern run dialogue".
    *   Enables "End task in taskbar by right click".
*   **Privacy & Annoyances:**
    *   Disables automatic installation of recommended Windows Store apps.
    *   Disables various tracking and advertising features (activity history, advertising ID, tailored experiences, diagnostic data, etc.).
    *   Disables transmission of typing data.
    *   Disables tips, suggestions, welcome experience, and Start Menu recommendations.
    *   Disables suggestions in "timeline".
    *   Disables Windows Spotlight and "fun facts" on the lock screen.
    *   Disables Widgets.
    *   Disables Windows Copilot features (exposed to Group Policy):
        - Paint: Co-Creator, Generative Fill, Image Creator.
    *   Disables Copilot+ Recall (and other "WindowsAI" features exposed to Group Policy):
        - Recall Enablement, Recall Export, AI Data Analysis, ClickToDo, SettingsAgent.
    *   Disables "Search with AI" in the task bar search box.
    *   Disables Start Menu suggestions from Windows Store (for apps not currently installed).
    *   Disables clipboard history.
*   **System Configuration:**
    *   Sets Windows Terminal as the default console.
    *   Disables Fast Startup.
    *   Enables "Receive updates for other Microsoft Products".
    *   Disables Windows Update Delivery Optimization (P2P downloads).
    *   Enable long paths (remove MAX_PATH limitations).
*   **Debloating & Cleanup (Optional):**
    *   Removes specified AppX packages (see [assets/txt/debloat.txt](assets/txt/debloat.txt)) using the [`-Debloat`](#debloating) switch.
    *   Removes the Microsoft Edge shortcut from the Public Desktop.
    *   Uninstalls OneDrive (scope depends on execution mode).
*   **Application Settings:**
    *   Applies custom settings for Notepad:
        - Misc: Open files in a new window.
        - Enable: Word wrap, Formatting, Recent Files, Spell Check, Autocorrect.
        - Disable: Copilot.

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

*   **`-Debloat`**: Performs the debloating actions (removing apps listed in [assets/txt/debloat.txt](assets/txt/debloat.txt)). Combine this with `-AllUsers` to control the debloating scope.

    *   **Debloat for current user:**
        ```powershell
        powershell -ExecutionPolicy Bypass -File ".\Run.ps1" -Debloat
        ```
    *   **Debloat for all current users AND future users:**
        ```powershell
        powershell -ExecutionPolicy Bypass -File ".\Run.ps1" -AllUsers -Debloat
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
| **OneDrive Removal**  | Runs uninstallers found in *current user's* registry (HKCU).                        | Runs HKCU & HKLM uninstallers and stops OneDrive installing for *new users*. *Notifies* if OneDrive is detected in other user profiles (manual removal needed). |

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
