#!/usr/bin/env python3
"""
discord-phoenix-patch — auto-patch watcher
==========================================
Watches the Discord Canary install for updates and re-applies patch.py
automatically whenever a new build appears (or a patched exe gets
replaced by an unpatched one).

How it works:
  * Polls every 10s the files that change on update:
    install-state/phoenix.toml, the newest phoenix-* build exe, the root
    launcher exe and the newest Electron (app-*) exe (size + mtime).
  * On any change, waits until the files are stable (download finished),
    closes DiscordCanary, runs patch.py from this folder, then relaunches
    Discord if it was running before.
  * State and log live in %LOCALAPPDATA%\\DiscordPhoenixPatch\\.
  * Single-instance via a pid lock file.

Usage:
  py watcher.py            # run forever (used by the scheduled task)
  py watcher.py --once     # check once; patch if something changed; exit

Install as a logon task with install_autopatch.bat (double-click), or:
  schtasks /create /tn DiscordPhoenixPatchWatcher /sc onlogon ^
    /tr "pyw.exe \"%~dp0watcher.py\"" /f
"""

import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PATCH_PY = os.path.join(HERE, 'patch.py')
APPDIR = os.environ.get('DISCORDCANARY_DIR') or os.path.join(
    os.environ.get('LOCALAPPDATA', ''), 'DiscordCanary')
STATEDIR = os.path.join(os.environ.get('LOCALAPPDATA', ''), 'DiscordPhoenixPatch')
STATE_FILE = os.path.join(STATEDIR, 'watcher_state.json')
LOG_FILE = os.path.join(STATEDIR, 'watcher.log')
LOCK_FILE = os.path.join(STATEDIR, 'watcher.lock')
POLL_SECONDS = 10


def log(msg):
    line = f'{time.strftime("%Y-%m-%d %H:%M:%S")} {msg}'
    print(line, flush=True)
    try:
        os.makedirs(STATEDIR, exist_ok=True)
        with open(LOG_FILE, 'a', encoding='utf-8') as f:
            f.write(line + '\n')
    except OSError:
        pass


def newest_build(prefix_pattern):
    cands = []
    try:
        names = os.listdir(APPDIR)
    except OSError:
        return None
    for n in names:
        if re.match(prefix_pattern, n) and os.path.isdir(os.path.join(APPDIR, n)):
            ver = [int(x) for x in n.split('-', 1)[1].split('.') if x.isdigit()]
            cands.append((ver, os.path.join(APPDIR, n)))
    if not cands:
        return None
    cands.sort()
    return cands[-1][1]


def tracked_files():
    files = [
        os.path.join(APPDIR, 'install-state', 'phoenix.toml'),
        os.path.join(APPDIR, 'launcher_settings.toml'),
        os.path.join(APPDIR, 'DiscordCanary.exe'),
    ]
    pb = newest_build(r'phoenix-\d+\.\d+\.\d+$')
    if pb:
        files.append(os.path.join(pb, 'DiscordCanary.exe'))
    eb = newest_build(r'app-\d+\.\d+\.\d+$')
    if eb:
        files.append(os.path.join(eb, 'DiscordCanary.exe'))
    return files


def signature():
    sig = []
    for p in tracked_files():
        try:
            st = os.stat(p)
            sig.append([p, st.st_size, st.st_mtime_ns])
        except OSError:
            sig.append([p, -1, -1])
    return sig


def load_state():
    try:
        with open(STATE_FILE, encoding='utf-8') as f:
            return json.load(f).get('sig')
    except (OSError, ValueError):
        return None


def save_state(sig):
    try:
        os.makedirs(STATEDIR, exist_ok=True)
        with open(STATE_FILE, 'w', encoding='utf-8') as f:
            json.dump({'sig': sig, 'updated': time.time()}, f)
    except OSError:
        pass


def discord_running():
    r = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq DiscordCanary.exe'],
                       capture_output=True, text=True)
    return 'DiscordCanary.exe' in (r.stdout or '')


def relaunch_discord():
    desktop = os.path.join(os.environ.get('USERPROFILE', ''), 'Desktop')
    for cand in [os.path.join(desktop, 'Discord Phoenix.lnk')]:
        if os.path.exists(cand):
            try:
                os.startfile(cand)
                log(f'relaunched via shortcut: {cand}')
                return
            except OSError as e:
                log(f'relaunch via shortcut failed: {e}')
    root_exe = os.path.join(APPDIR, 'DiscordCanary.exe')
    if os.path.exists(root_exe):
        subprocess.Popen([root_exe])
        log('relaunched via root launcher exe')


def apply_patch():
    was_running = discord_running()
    log('change detected -> running patch.py')
    r = subprocess.run([sys.executable, PATCH_PY], cwd=HERE,
                       capture_output=True, text=True)
    out = (r.stdout or '') + (r.stderr or '')
    for line in out.splitlines():
        log('patch: ' + line)
    log(f'patch.py exit code: {r.returncode}')
    if was_running:
        time.sleep(2)
        relaunch_discord()
    return r.returncode


def wait_stable(prev_sig):
    """Wait until tracked-file signatures stop changing (download finished)."""
    stable = 0
    cur = prev_sig
    while stable < 2:
        time.sleep(POLL_SECONDS)
        nxt = signature()
        if nxt == cur:
            stable += 1
        else:
            stable = 0
            cur = nxt
    return cur


def check_once():
    sig = signature()
    saved = load_state()
    if saved is None:
        save_state(sig)
        log('baseline state saved (no patch run)')
        return 0
    if sig == saved:
        return 0
    log('update detected (tracked files changed)')
    sig = wait_stable(sig)
    rc = apply_patch()
    # re-baseline AFTER patching (patching changes mtimes itself)
    save_state(signature())
    log(f'baseline updated after patch (rc={rc})')
    return rc


def acquire_lock():
    os.makedirs(STATEDIR, exist_ok=True)
    if os.path.exists(LOCK_FILE):
        try:
            with open(LOCK_FILE) as f:
                pid = int(f.read().strip() or '0')
            # check if that pid is alive
            r = subprocess.run(['tasklist', '/FI', f'PID eq {pid}'],
                               capture_output=True, text=True)
            if str(pid) in (r.stdout or ''):
                log(f'another watcher instance is already running (pid {pid})')
                return False
        except (OSError, ValueError):
            pass
    with open(LOCK_FILE, 'w') as f:
        f.write(str(os.getpid()))
    return True


def release_lock():
    try:
        os.remove(LOCK_FILE)
    except OSError:
        pass


def install_startup():
    """Create a Startup-folder shortcut so the watcher starts at logon.

    Fallback for machines where creating a scheduled task is denied.
    """
    startup = os.path.join(os.environ.get('APPDATA', ''),
                           r'Microsoft\Windows\Start Menu\Programs\Startup')
    link = os.path.join(startup, 'DiscordPhoenixPatchWatcher.lnk')
    pyw = shutil.which('pyw') or shutil.which('pythonw') or sys.executable
    watcher = os.path.join(HERE, 'watcher.py')

    def q(s):
        return "'" + s.replace("'", "''") + "'"

    ps = ("$ws=New-Object -ComObject WScript.Shell; "
          f"$s=$ws.CreateShortcut({q(link)}); "
          f"$s.TargetPath={q(pyw)}; "
          f"$s.Arguments='\"{watcher}\"'; "
          f"$s.WorkingDirectory={q(HERE)}; "
          "$s.WindowStyle=7; $s.Save()")
    r = subprocess.run(['powershell', '-NoProfile', '-Command', ps],
                       capture_output=True, text=True)
    if r.returncode == 0 and os.path.exists(link):
        log(f'startup shortcut installed: {link}')
        return 0
    log(f'startup shortcut install FAILED: {(r.stderr or r.stdout or "").strip()[:200]}')
    return 1


def main():
    if '--install-startup' in sys.argv:
        return install_startup()
    if '--once' in sys.argv:
        return check_once()
    if not acquire_lock():
        return 1
    log(f'watcher started (pid {os.getpid()}) watching {APPDIR}')
    try:
        if load_state() is None:
            save_state(signature())
            log('baseline saved')
        while True:
            try:
                sig = signature()
                saved = load_state()
                if saved is not None and sig != saved:
                    log('update detected (tracked files changed)')
                    sig = wait_stable(sig)
                    rc = apply_patch()
                    save_state(signature())
                    log(f'baseline updated after patch (rc={rc})')
            except Exception as e:  # never die on a transient error
                log(f'watcher loop error (continuing): {e!r}')
            time.sleep(POLL_SECONDS)
    except KeyboardInterrupt:
        log('watcher stopped by user')
    finally:
        release_lock()
    return 0


if __name__ == '__main__':
    sys.exit(main())
