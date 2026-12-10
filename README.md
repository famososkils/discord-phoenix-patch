<p align="center">
  <img src="logo.png" width="180" alt="Discord Phoenix logo">
</p>

# discord-phoenix-patch

Removes the **"No Access — This account does not have access to Phoenix"** gate from Discord Phoenix (the Rust client of Discord Canary) and rebrands icon/name to **Discord Phoenix**.

![platform](https://img.shields.io/badge/platform-Windows-0078D6) ![python](https://img.shields.io/badge/Python-3.8%2B-3776AB)

## The problem

Phoenix is rolled out gradually. If your account is not in the `2026-12-phoenix-app-access-desktop` experiment, you get the lockout screen:

> **No Access** — This account does not have access to Phoenix. Switch back to keep using Discord.

The lock is **client-side**: the server accepts the connection just fine (the log shows a gateway `READY` and messages loading); it is the app itself (`access_gate.rs` → `is_access_gate_blocked`) that checks your experiment variant and, when you are not in the allowed bucket, swaps the UI for the "No Access" screen and fires the `desktop_access_gate_blocked` analytics event.

## What the script does

1. Finds your install at `%LOCALAPPDATA%\DiscordCanary` and the current Phoenix build (`install-state/phoenix.toml`).
2. Closes DiscordCanary (skip with `--no-kill`).
3. **Gate patch**: locates `is_access_gate_blocked` on its own — via the xref to the `desktop_access_gate_blocked` string, the function bounds in `.pdata`, and its characteristic prologue (`sub rsp,28; cmp dword [rcx+<disp32>],3`) — then replaces its first bytes with `xor eax,eax; ret` (always returns "not blocked"). No hardcoded offsets: it works across builds.
4. **Screen-share region guard patch**: the Brazil-only "Screen Sharing Unavailable" lock comes from a parser tied to the `brazil_online_safety_of_women` experiment. The script locates that parser (same xref technique) and patches its entry to `xor eax,eax; ret`, leaving the caller-side "no restriction" state untouched. Note: if the server also enforces the region lock when starting a stream, the UI will open but Go Live may still fail server-side.
5. **Icon**: recolors the embedded icon frames in the exes (root launcher, Electron and Phoenix) with a red→orange gradient (the white Clyde is kept), without changing any sizes. Generates `phoenix.ico` and replaces the `app.ico` copies.
6. **Name**: replaces `Discord Canary` with `DiscordPhoenix` in the exes' version resources (`ProductName`/`FileDescription`), renames the shortcuts to **Discord Phoenix** (Desktop and Start Menu) pointing at the new icon, and updates `MuiCache`/`DisplayName` in the registry.
7. Forces `distribution = "phoenix"` in `launcher_settings.toml` so the launcher always opens Phoenix.

Automatic backups: every exe gets a `<name>.orig` and every `.ico` gets a `.preicon.bak` (created once). To revert, restore the backups.

## Usage

Requirements: Windows 10/11, Discord Canary installed, Python 3.8+.

### Don't have Discord Canary yet?

The Phoenix client only ships with the **Canary** channel. If the script
says Discord Canary is not installed:

1. Download Discord Canary for Windows (x64) — official link:
   [discord.com/api/downloads/distributions/app/installers/latest?platform=win&channel=canary&arch=x64](https://discord.com/api/downloads/distributions/app/installers/latest?platform=win&channel=canary&arch=x64)
2. Install it, open it once and log in.
3. Wait until the Phoenix client has downloaded (a `phoenix-*` folder
   appears under `%LOCALAPPDATA%\DiscordCanary`).
4. Close Discord and run the patch (`patch.bat` or `py patch.py`).

If you run the script without Canary installed, it prints these steps and
offers to open the download page for you.

**Easiest way:** double-click **`patch.bat`**. It finds Python for you (and
tells you where to get it if missing), closes Discord Canary, runs the
patch and prints a summary at the end.

Or from a terminal:

```powershell
# close Discord Canary first (the script does it for you unless --no-kill)
py patch.py
```

Options:

```powershell
py patch.py --dry-run   # shows what would be done, writes nothing
py patch.py --no-kill   # does not close DiscordCanary automatically
```

Then launch the **Discord Phoenix** shortcut.

## The name in Windows Search

The icon changes everywhere immediately. The **text** in Windows Search/Start may keep showing "Discord Canary" for a while, because Windows keeps its own app-name cache (the AppResolver cache plus SearchHost's `AppsIndex.db`) recorded at install/update time — before the patch. To force a refresh:

1. Quit Discord Phoenix completely.
2. Delete any `Discord Canary.lnk` shortcuts the launcher recreates on every launch (Desktop, Start Menu) — or create a **folder** named `Discord Canary.lnk` in their place (the launcher cannot overwrite a folder with a file, and a folder is not read as a shortcut by the resolver).
3. With `explorer`, `SearchHost`, `StartMenuExperienceHost`, `ShellExperienceHost`, `TextInputHost`, `backgroundTaskHost` and `RuntimeBroker` stopped (Task Manager → End task), delete:
   - `%LOCALAPPDATA%\Microsoft\Windows\Caches\{3DA71D5A-20CC-432F-A115-DFE92379E91F}*.db`
   - `%LOCALAPPDATA%\Packages\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\LocalState\Search\AppsIndex.db` (+ `-wal`/`-shm`)
4. Restart Explorer and search again.

On the next Discord update the name should also flip on its own, since the exes are now registered as Phoenix.

## Auto-patch on update (watcher)

Updates wipe the patch, so `watcher.py` can re-apply it automatically:

- Double-click **`install_autopatch.bat`** once. It registers a logon task
  (`DiscordPhoenixPatchWatcher`) — or, if task creation is denied, a
  Startup-folder shortcut — and starts the watcher right away.
- The watcher polls the install every 10 seconds (Phoenix build folder,
  root launcher, Electron exe, `install-state/phoenix.toml`). When a
  change is detected and the download is finished, it closes Discord,
  runs `patch.py`, and relaunches Discord if it was open.
- Log: `%LOCALAPPDATA%\DiscordPhoenixPatch\watcher.log`.
- Manual check: `py watcher.py --once`.
- Remove: `schtasks /delete /tn "DiscordPhoenixPatchWatcher" /f`
  (and delete `DiscordPhoenixPatchWatcher.lnk` from `shell:startup` if used).

## Updates wipe the patch

Every Phoenix/Electron update overwrites the exes and undoes the gate, icon and name patches. Just run `py patch.py` again (or let the watcher do it). If a future build makes the script report "gate: NOT found", the function changed shape — it needs remapping (the method is described above and implemented in `find_gate_patch_offset`).

## Known side effect

Patched exes lose their Authenticode signature. Practical consequence: **Krisp** (noise suppression) refuses to enable itself because the host is no longer signed by Discord ("host not verified as signed by Discord") — you fall back to standard noise suppression. Everything else works normally.

## Disclaimer

Unaffiliated with Discord Inc. Modifying the client may violate the Terms of Service; use at your own risk. The patches are local to your PC — nothing is sent anywhere besides the app's own normal traffic.
