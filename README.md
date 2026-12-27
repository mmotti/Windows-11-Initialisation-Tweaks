# Windows 11 Initialization Tweaks

![Demonstration](assets/img/demo030425.gif)

This PowerShell script helps streamline the setup of a fresh Windows 11 installation by applying various customization tweaks, privacy enhancements, and debloating options.

> [!IMPORTANT]
> - **Only Windows 11 Pro is officially supported.** Home can't apply Group Policy, so the AI and privacy settings marked `GP` in [Features](#features) (Widgets, Recall, Click to Do, the Settings agent, Paint AI, Copilot, activity history and File Explorer search suggestions) are skipped. The other tweaks and debloat still apply, but some may not work correctly.
> - **Administrator rights are required.** The script relaunches itself as administrator if needed. Standard (non-admin) accounts can't run it for themselves; run it from an administrator account with `-AllUsers` instead.
> - Your theme and wallpaper are replaced, and clipboard history and Phone Link are turned off. See [Features](#features) for everything that changes.
> - The script's settings can be set back to the Windows defaults. See [Restoring Windows Defaults](#restoring-windows-defaults).
> - Use at your own risk.

> [!WARNING]
> **Debloating can uninstall OneDrive.** The menu asks first; with switches, `-Debloat` removes it unless you add `-KeepOneDrive`. If you use OneDrive (including Desktop, Documents or Pictures backup), make sure your files are synced and set to *Always keep on this device* first, as online-only files can't be opened once it's removed. Restoring defaults does not reinstall it.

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
- Applies Notepad settings: open files in a new tab; word wrap, formatting, recent files, spell check and autocorrect on

</details>

## Prerequisites

*   Windows 11 Pro (Build 22000 or higher)
*   PowerShell 5.1 or higher
*   An administrator account
*   Internet access to download Microsoft's [LGPO.exe](https://www.microsoft.com/download/details.aspx?id=55319). When running a downloaded copy, it's saved to `bin` and reused (or place `LGPO.exe` in `bin` yourself to run offline)

## Quick Start

Open PowerShell and run:

```powershell
irm https://raw.githubusercontent.com/mmotti/Windows-11-Initialisation-Tweaks/main/Launch.ps1 | iex
```

This downloads the script to a temporary folder, asks for administrator rights if needed, and shows a menu to choose what to do. When it finishes, the downloaded files (including LGPO.exe) are deleted, so only the changes you chose remain.

To skip the menu, pass the [options](#options) like this:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/mmotti/Windows-11-Initialisation-Tweaks/main/Launch.ps1))) -Tweaks -Debloat
```

You can read [Launch.ps1](Launch.ps1) before running it.

## Running a Downloaded Copy

1.  Download the repository (clone it or download the ZIP). Keep `Run.ps1` and the whole [assets](assets) folder together.
2.  Open PowerShell in that folder and run:
    ```powershell
    powershell -ExecutionPolicy Bypass -File ".\Run.ps1"
    ```

Without options, a menu asks what to do and who for. Add [options](#options) to skip it.

## Options

Choose what to do with one of these (or with `-Tweaks -Debloat` for both). With none of them, the menu appears.

| Option | What it does |
| :----- | :----------- |
| `-Tweaks` | Applies the registry tweaks, Group Policy settings, Notepad settings and the other items in [Features](#features). |
| `-Debloat` | Removes the apps in [debloat.txt](assets/txt/debloat.txt) and uninstalls OneDrive. |
| `-RestoreDefaults` | Sets the script's settings back to the Windows defaults. See [Restoring Windows Defaults](#restoring-windows-defaults). |

These work with any of the above, and with the menu:

| Option | What it does |
| :----- | :----------- |
| `-KeepOneDrive` | Keeps OneDrive installed. Only with `-Debloat`. |
| `-AllUsers` | Applies to every existing user profile instead of only the current user. See [How Modes Affect Actions](#how-modes-affect-actions). With the menu, skips the "who for" question. |
| `-NoWait` | Doesn't pause when the script finishes. |
| `-Verbose` | Shows every individual change (each registry file, policy and app) instead of a summary. |

### Examples

*   **Tweaks for the current user:**
    ```powershell
    powershell -ExecutionPolicy Bypass -File ".\Run.ps1" -Tweaks
    ```
*   **Tweaks and debloat for all users, keeping OneDrive:**
    ```powershell
    powershell -ExecutionPolicy Bypass -File ".\Run.ps1" -Tweaks -Debloat -AllUsers -KeepOneDrive
    ```
*   **Debloat only:**
    ```powershell
    powershell -ExecutionPolicy Bypass -File ".\Run.ps1" -Debloat
    ```
## How Modes Affect Actions

The `-AllUsers` mode changes how certain actions are performed compared to the default (Current User) mode:

| Action                | Default (Current User)                                                              | `-AllUsers`                                                                                                   |
| :-------------------- | :---------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------ |
| **Registry Tweaks**   | Applies HKCU keys to current user. Applies HKLM keys system-wide.                   | Converts HKCU keys and applies them to *each existing user's* profile. Applies HKLM keys system-wide.       |
| **Debloat** (`-Debloat`) | Uninstalls specified packages for the *current user*.                               | Uninstalls for *all users* AND removes *provisioned packages* (for new users).                                |
| **Notepad Settings**  | Copies [settings.dat](assets/dat/WindowsNotepad/settings.dat) to the *current user's* Notepad settings folder.              | Copies [settings.dat](assets/dat/WindowsNotepad/settings.dat) to *each existing user's* Notepad settings folder.                                      |
| **OneDrive Removal** (`-Debloat`) | Runs uninstallers found in *current user's* registry (HKCU).                        | Runs HKCU & HKLM uninstallers and stops OneDrive installing for *new users*. *Notifies* if OneDrive is detected in other user profiles (manual removal needed). |

**Note:** System-wide settings (like HKLM registry keys and Group Policy settings) are generally applied regardless of the chosen mode. The mode primarily dictates how user-specific settings (HKCU registry, user-installed apps, profile files) are handled.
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
    <!-- Example: Apply the tweaks and don't wait -->
    <Command>powershell.exe -ExecutionPolicy Bypass -File C:\Tweaks\Run.ps1 -Tweaks -NoWait</Command>
  </LogonCommand>
</Configuration>
```

Save this configuration as a `.wsb` file (e.g., `SandboxTweak.wsb`) and double-click it to launch a pre-configured Sandbox instance.
## Notes

*   **Group Policy:** Settings in [assets/txt/policies.txt](assets/txt/policies.txt) (LGPO text format) are applied as local Group Policy using LGPO.exe, alongside any existing local policies. Skipped on Windows 11 Home.
*   **Explorer Restart:** The script temporarily stops `explorer.exe` to ensure certain settings (like taskbar alignment and icon sizes) apply correctly. It will restart Explorer automatically before finishing.
*   **New Users:** Group Policy settings apply to every user, including users created later. Other per-user tweaks are not applied to new users automatically: once a new user has signed in for the first time, run the script as that user if they're an administrator, or from an administrator account with `-AllUsers`.
*   **Compatibility:** While designed for Windows 11, some tweaks might work on Windows 10, but this is not tested or guaranteed.

## Restoring Windows Defaults

To set everything the script changes back to how Windows ships, run:

```powershell
powershell -ExecutionPolicy Bypass -File ".\Run.ps1" -RestoreDefaults
```

You can also choose **Restore Windows defaults** from the menu. Add `-AllUsers` to restore the defaults for every user profile. You'll be asked to confirm first. The script then:

*   **Registry:** applies the matching file in [assets/reg-defaults](assets/reg-defaults) for each tweak. Settings that Windows doesn't store until you change them are removed, and the rest are set to their default value.
*   **Group Policy:** sets the script's policies (those in [policies.txt](assets/txt/policies.txt)) back to *Not Configured*. Your other local policies are left alone. If you had set any of these yourself, they will be Not Configured too.

This resets to Microsoft's defaults, not to how your PC was before. That includes the privacy options Windows setup preselects (such as optional diagnostic data and tailored experiences), which you can change again in **Settings > Privacy & security**. Sign out and back in (or restart) afterwards.

Some changes aren't reset:

*   **Settings app only:** lock screen status, and Windows Spotlight as the desktop background (the light Windows theme is restored instead). Turn these back on in **Settings > Personalization**.
*   **Not undone:** removed apps, the OneDrive uninstall, Notepad settings, the Public Desktop shortcut and the Microsoft Update setting.
