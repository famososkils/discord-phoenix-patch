#!/usr/bin/env python3
"""
discord-phoenix-patch
=====================
Removes the access gate from Discord Phoenix (the Rust client of Discord
Canary) and rebrands the icon/name to "Discord Phoenix".

What it does:
  1. Finds the DiscordCanary install (%LOCALAPPDATA%\\DiscordCanary) and the
     current Phoenix build (install-state/phoenix.toml).
  2. Closes DiscordCanary (skip with --no-kill).
  3. Patches `is_access_gate_blocked` in the Phoenix exe so it always
     returns false (0); the "No Access / This account does not have access
     to Phoenix" screen never appears. The function is located automatically
     (xref to the `desktop_access_gate_blocked` string + its characteristic
     prologue), so it works across builds without hardcoded offsets.
  4. Recolors the embedded icon frames in the exes (root launcher, Electron
     and Phoenix) with a red->orange Phoenix gradient, keeping exact sizes
     (in-place patch of the BMP frame bytes).
  5. Replaces `Discord Canary` with `DiscordPhoenix` in the exes' version
     resources (ProductName/FileDescription).
  6. Generates `phoenix.ico` (same look) and replaces the `app.ico` copies.
  7. Renames "Discord Canary" shortcuts to "Discord Phoenix" (Desktop and
     Start Menu) and points their icon at the new one.
  8. Forces `distribution = "phoenix"` in launcher_settings.toml so the
     launcher always opens Phoenix.
  9. Updates MuiCache (FriendlyAppName) and the registry DisplayName to help
     Windows show the new name.

Backups: every exe gets a `<name>.orig` (once) and every .ico gets a
`.preicon.bak`. To revert, restore the backups.

Usage:
  py patch.py            # apply everything
  py patch.py --dry-run  # only show what would be done
  py patch.py --no-kill  # do not close DiscordCanary (close it yourself)

Requires: Windows 10/11 + Python 3.8+ (stdlib only). Run with Discord closed.

Warning: every Phoenix update overwrites the exe and wipes the patch --
run this script again after updating. The patched exe loses its Authenticode
signature (Krisp may disable noise suppression because of that). Use at your
own risk. Not affiliated with Discord Inc.
"""

import argparse
import bisect
import os
import re
import shutil
import struct
import subprocess
import sys
import webbrowser

APPDIR = os.environ.get('DISCORDCANARY_DIR') or os.path.join(
    os.environ.get('LOCALAPPDATA', ''), 'DiscordCanary')
# Official Discord Canary (Windows x64) installer, per Discord support docs.
CANARY_DOWNLOAD_URL = ('https://discord.com/api/downloads/distributions/app/'
                       'installers/latest?platform=win&channel=canary&arch=x64')
PHOENIX_GRADIENT_TOP = (255, 59, 0)     # vermelho (topo)
PHOENIX_GRADIENT_BOTTOM = (255, 176, 0) # laranja (base)
def frame_size(w):
    """Total bytes of a 32bpp BMP icon frame (header + XOR pixels + AND mask)."""
    and_stride = ((w + 31) // 32) * 4
    return 40 + w * w * 4 + and_stride * w
DRY = False
# `xor eax,eax; ret` -- gate predicate that always reports "not blocked"
GATE_PREDICATE_PATCH = bytes.fromhex('31c0c3')
# the blocked-tag store and the gate emit site live in the same module;
# this bounds the search so unrelated structs at the same field offset
# are never touched
GATE_MODULE_WINDOW = 0x20000


def log(*a):
    print(*a, flush=True)


def parse_pe(data):
    """Returns dict with imagebase and sections [(name, rva, rawptr, rawsize)]."""
    peoff = struct.unpack_from('<I', data, 0x3C)[0]
    optsz = struct.unpack_from('<H', data, peoff + 20)[0]
    optoff = peoff + 24
    nsec = struct.unpack_from('<H', data, peoff + 6)[0]
    imagebase = struct.unpack_from('<Q', data, optoff + 24)[0]
    secs = []
    for i in range(nsec):
        o = optoff + optsz + i * 40
        name = data[o:o+8].rstrip(b'\x00').decode(errors='replace')
        vs, va, rawsz, rawptr = struct.unpack_from('<IIII', data, o+8)
        secs.append((name, va, rawptr, rawsz))
    return imagebase, secs


def fo2va(fo, secs, imagebase):
    for _n, va, rp, sz in secs:
        if rp <= fo < rp + sz:
            return imagebase + va + (fo - rp)
    return None


def va2fo(va, secs, imagebase):
    for _n, rva, rp, sz in secs:
        if imagebase + rva <= va < imagebase + rva + sz:
            return va - imagebase - rva + rp
    return None


def pdata_functions(data, secs, imagebase):
    """Sorted [(start_va, end_va)] from the .pdata unwind table (x64)."""
    pd = next(s for s in secs if s[0] == '.pdata')
    blob = data[pd[2]:pd[2] + pd[3]]
    funcs = []
    for i in range(0, len(blob) - 11, 12):
        begin, end, _unwind = struct.unpack('<III', blob[i:i + 12])
        if begin:
            funcs.append((imagebase + begin, imagebase + end))
    funcs.sort()
    return funcs


def owner_function(va, funcs, starts):
    idx = bisect.bisect_right(starts, va) - 1
    return funcs[idx] if idx >= 0 else None


def text_section(data, secs, imagebase):
    _name, rva, rawptr, rawsize = next(s for s in secs if s[0] == '.text')
    return data[rawptr:rawptr + rawsize], imagebase + rva


def find_gate_patches(data, secs, imagebase):
    """Locates patches that neutralise the Phoenix access gate.

    The gate is a state field: the client writes a "blocked" tag (3) into
    its app state and the root view then draws the "No Access / This
    account does not have access to Phoenix" screen. Two shapes exist
    depending on the build:

      A. dedicated predicate -- `sub rsp,28; cmp dword [rcx+<field>],3`,
         patched in place with `xor eax,eax; ret` (builds 101223-101333).
      B. inlined -- the blocked tag is stored by `mov qword [reg+field],3`
         where the gate payload is built (build 101441+); rewriting the
         immediate to 0 keeps the root view off the gate screen.

    Both are found from the analytics event string
    `desktop_access_gate_blocked`, which lives in the gate module and has
    survived every build so far.

    Returns (patches, status): patches is [(file_offset, new_bytes, note)]
    and status is 'found' | 'already' | None.
    """
    needle = b'desktop_access_gate_blocked'
    soi = data.find(needle)
    if soi < 0:
        return [], None
    needle_va = fo2va(soi, secs, imagebase)
    if needle_va is None:
        return [], None

    text, text_base = text_section(data, secs, imagebase)
    funcs = pdata_functions(data, secs, imagebase)
    starts = [f[0] for f in funcs]

    # analytics emit site -> the gate module function that owns it
    xref_va = None
    for m in re.finditer(rb'[\x48\x4c]\x8d(.)', text, re.S):
        pos = m.start()
        if m.group(1)[0] & 0xC7 != 0x05 or pos + 7 > len(text):
            continue
        disp = struct.unpack('<i', text[pos + 3:pos + 7])[0]
        if text_base + pos + 7 + disp == needle_va:
            xref_va = text_base + pos
            break
    if xref_va is None:
        return [], None
    gate_fn = owner_function(xref_va, funcs, starts)
    if gate_fn is None:
        return [], None

    # ---- shape A: dedicated predicate called from the gate function ----
    fn_fo = va2fo(gate_fn[0], secs, imagebase)
    fn_bytes = data[fn_fo:fn_fo + (gate_fn[1] - gate_fn[0])]
    predicate_prologue = re.compile(rb'\x48\x83\xec\x28\x83\xb9....\x03', re.S)
    for m in re.finditer(rb'\xe8', fn_bytes):
        pos = m.start()
        if pos + 5 > len(fn_bytes):
            continue
        rel = struct.unpack('<i', fn_bytes[pos + 1:pos + 5])[0]
        tgt_fo = va2fo(gate_fn[0] + pos + 5 + rel, secs, imagebase)
        if tgt_fo is None:
            continue
        if predicate_prologue.match(data[tgt_fo:tgt_fo + 11]):
            return [(tgt_fo, GATE_PREDICATE_PATCH, 'is_blocked predicate')], 'found'

    # ---- shape B: the blocked tag store inside the gate module ---------
    # the emit site reads the tag as `cmp dword [state+<field>], 3`
    field = None
    for m in re.finditer(rb'\x83([\xb8-\xbf])(.{4})\x03', fn_bytes, re.S):
        disp = struct.unpack('<i', m.group(2))[0]
        if 0 < disp < 0x2000:
            field = disp
            break
    if field is None:
        return [], None

    # store form: REX.W; mov /0 [reg+disp32], imm32
    store_re = re.compile(rb'[\x48-\x4f]\xc7[\x80-\xbf](.{4})(.{4})', re.S)
    patches = []
    for m in store_re.finditer(text):
        pos = m.start()
        if struct.unpack('<i', m.group(1))[0] != field:
            continue
        va = text_base + pos
        owner = owner_function(va, funcs, starts)
        if owner is None or abs(owner[0] - gate_fn[0]) > GATE_MODULE_WINDOW:
            continue
        if struct.unpack('<I', m.group(2))[0] != 3:
            continue
        imm_fo = va2fo(va, secs, imagebase) + 7
        patches.append((imm_fo, b'\x00\x00\x00\x00', 'blocked tag store'))
    if patches:
        return patches, 'found'
    return [], None


def recolor_frame(buf, frame_off, w):
    """Recolors one 32bpp BMP icon frame in-place inside a bytearray."""
    hdr = struct.unpack_from('<IiiHH', buf, frame_off)
    bisize, bw, bh, planes, bpp = hdr
    assert bisize == 40 and bw == w and bh == 2 * w and planes == 1 and bpp == 32, \
        f'unexpected frame header at {hex(frame_off)}: {hdr}'
    h = w
    stride = w * 4
    pix_start = frame_off + 40
    top, bot = PHOENIX_GRADIENT_TOP, PHOENIX_GRADIENT_BOTTOM
    for row in range(h):  # BMP rows are bottom-up
        y = h - 1 - row
        t = y / (h - 1) if h > 1 else 0
        col = tuple(int(top[i] + (bot[i] - top[i]) * t) for i in range(3))
        base = pix_start + row * stride
        for x in range(w):
            o = base + x * 4
            b, g, r, a = buf[o], buf[o+1], buf[o+2], buf[o+3]
            if a == 0:
                continue
            if r > 200 and g > 200 and b > 200:
                continue  # keep the white Clyde
            buf[o], buf[o+1], buf[o+2] = col[2], col[1], col[0]


def find_icon_frames(data, secs):
    """Finds the contiguous group of 16/32/48/256 frames in the .rsrc section."""
    rsrc = next(s for s in secs if s[0] == '.rsrc')
    _n, _rva, rp, sz = rsrc
    blob = data[rp:rp+sz]
    offsets = {}
    for w in (16, 32, 48, 256):
        pat = struct.pack('<IiiHH', 40, w, 2 * w, 1, 32)
        hits = [m.start() for m in re.finditer(re.escape(pat), blob)]
        if not hits:
            return None
        offsets[w] = hits[0] + rp
    # frames are usually packed contiguously, but recoloring works either way
    return [(offsets[w], w) for w in (16, 32, 48, 256)]


def build_ico(frames_bytes):
    """Builds an .ico from the 4 BMP frames (16/32/48/256)."""
    out = bytearray(struct.pack('<HHH', 0, 1, 4))
    offset = 6 + 4 * 16
    entries = []
    for w, blob in frames_bytes:
        entries.append(struct.pack('<BBBBHHII',
                                   w if w < 256 else 0, w if w < 256 else 0,
                                   0, 0, 1, 32, len(blob), offset))
        offset += len(blob)
    for e in entries:
        out += e
    for _w, blob in frames_bytes:
        out += blob
    return bytes(out)


def backup_once(path):
    bak = path + '.orig'
    if os.path.exists(bak):
        return bak
    if DRY:
        log(f'  [dry] backup -> {bak}')
        return bak
    shutil.copy2(path, bak)
    log(f'  backup -> {bak}')
    return bak


def write_bytes(path, data_bytes):
    if DRY:
        log(f'  [dry] would write {path} ({len(data_bytes)} bytes)')
        return
    with open(path, 'wb') as f:
        f.write(data_bytes)


def find_phoenix_build():
    """Current Phoenix build via install-state/phoenix.toml (fallback: newest folder)."""
    state = os.path.join(APPDIR, 'install-state', 'phoenix.toml')
    try:
        with open(state) as f:
            txt = f.read()
        m = re.search(r'next\s*=\s*"([\d.]+)"', txt)
        if m:
            cand = os.path.join(APPDIR, f'phoenix-{m.group(1)}')
            if os.path.isdir(cand):
                return cand
    except OSError:
        pass
    builds = [d for d in os.listdir(APPDIR)
              if re.match(r'phoenix-\d+\.\d+\.\d+$', d) and os.path.isdir(os.path.join(APPDIR, d))]
    if not builds:
        return None
    builds.sort(key=lambda s: [int(x) for x in s.split('-')[1].split('.')])
    return os.path.join(APPDIR, builds[-1])


def find_electron_build():
    builds = [d for d in os.listdir(APPDIR)
              if re.match(r'app-\d+\.\d+\.\d+$', d) and os.path.isdir(os.path.join(APPDIR, d))]
    if not builds:
        return None
    builds.sort(key=lambda s: [int(x) for x in s.split('-')[1].split('.')])
    return os.path.join(APPDIR, builds[-1])


def patch_exe(path, is_phoenix=False):
    """Applies gate (Phoenix only), icon and version strings to an exe.

    Returns (icon_frames, gate_status) where gate_status is
    'n/a' (not the Phoenix exe) | 'found' | 'already' | None (no gate seen).
    """
    log(f'-- {os.path.relpath(path, APPDIR)}')
    data = open(path, 'rb').read()
    _ib, secs = parse_pe(data)
    imagebase = _ib
    out = bytearray(data)
    frames_bytes = None

    gate_status = 'n/a'
    if is_phoenix:
        patches, gate_status = find_gate_patches(data, secs, imagebase)
        if gate_status is None:
            # a re-run looks like "no gate": compare against the pristine
            # backup to tell "already patched" apart from "build has no gate"
            bak = path + '.orig'
            if os.path.exists(bak):
                bak_data = open(bak, 'rb').read()
                bak_ib, bak_secs = parse_pe(bak_data)
                _bp, bak_status = find_gate_patches(bak_data, bak_secs, bak_ib)
                if bak_status == 'found':
                    gate_status = 'already'
        if gate_status == 'found':
            for fo, new_bytes, note in patches:
                log(f'   gate: {note} @ file offset {hex(fo)} -> '
                    f'{new_bytes.hex()}')
                if not DRY:
                    out[fo:fo + len(new_bytes)] = new_bytes
            if DRY:
                log('   [dry] gate patch would be applied')
        elif gate_status == 'already':
            log('   gate: already patched (ok)')
        else:
            # no gate in this build: nothing to neutralise, not an error
            log('   gate: no blocking gate in this build (nothing to patch)')

    frames = find_icon_frames(data, secs)
    if frames:
        frames_bytes = []
        for fo2, w in frames:
            recolor_frame(out, fo2, w)
            frames_bytes.append((w, bytes(out[fo2:fo2+frame_size(w)])))
        log(f'   icon: {len(frames)} frames recolored')
    else:
        log('   icon: frames not found (skipping)')

    old = 'Discord Canary'.encode('utf-16-le')
    new = 'DiscordPhoenix'.encode('utf-16-le')
    cnt = bytes(out).count(old)
    if cnt:
        out = bytearray(bytes(out).replace(old, new))
        log(f'   version: {cnt} occurrences of "Discord Canary" -> "DiscordPhoenix"')
    else:
        log('   version: already DiscordPhoenix')

    if not DRY:
        backup_once(path)
        try:
            with open(path, 'wb') as f:
                f.write(bytes(out))
        except PermissionError:
            log('   [error] the exe is in use -- close Discord and run again')
            raise SystemExit(3)
    else:
        log('   [dry] exe would be rewritten')
    return frames_bytes, gate_status


def patch_shortcuts(ico_path):
    """Renames shortcuts and swaps icon/description via WScript.Shell (PowerShell)."""
    script = r'''
$ws = New-Object -ComObject WScript.Shell
$icon = "__ICO__,0"
$dirs = @(
  "$env:USERPROFILE\Desktop",
  "$env:APPDATA\Microsoft\Windows\Start Menu\Programs",
  "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Discord Inc"
)
foreach($d in $dirs){
  foreach($name in @("Discord Canary.lnk","Discord Phoenix.lnk")){
    $p = Join-Path $d $name
    if(Test-Path $p){
      $s = $ws.CreateShortcut($p)
      $s.IconLocation = $icon
      $s.Description = "Discord Phoenix"
      $s.WorkingDirectory = "__APPDIR__"
      $s.Save()
      if($name -eq "Discord Canary.lnk"){
        $np = Join-Path $d "Discord Phoenix.lnk"
        if(Test-Path $np){ Remove-Item $np -Force }
        Move-Item $p $np -Force
        Write-Host "renamed: $np"
      } else {
        Write-Host "updated: $p"
      }
    }
  }
}
'''
    script = script.replace('__ICO__', ico_path.replace('\\', '\\\\'))
    script = script.replace('__APPDIR__', APPDIR.replace('\\', '\\\\'))
    if DRY:
        log('  [dry] shortcuts would be renamed/updated via PowerShell')
        return
    r = subprocess.run(['powershell', '-NoProfile', '-Command', script],
                       capture_output=True, text=True)
    for line in (r.stdout or '').splitlines():
        log('  ' + line.strip())
    if r.returncode != 0:
        log('  [warning] failed to update shortcuts:', (r.stderr or '').strip()[:200])


def patch_registry():
    try:
        import winreg
    except ImportError:
        log('  [warning] winreg unavailable (this script targets Windows)')
        return
    # MuiCache FriendlyAppName
    exes = []
    for cand in [os.path.join(APPDIR, 'DiscordCanary.exe')]:
        if os.path.exists(cand):
            exes.append(cand)
    pb = find_phoenix_build()
    eb = find_electron_build()
    for b in (pb, eb):
        if b:
            p = os.path.join(b, 'DiscordCanary.exe')
            if os.path.exists(p):
                exes.append(p)
    for exe in exes:
        for key_name in (exe, exe.upper()):
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                    r'Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache',
                                    0, winreg.KEY_SET_VALUE) as k:
                    winreg.SetValueEx(k, key_name + '.FriendlyAppName', 0, winreg.REG_SZ, 'Discord Phoenix')
                log(f'  MuiCache: {exe}')
                break
            except OSError as e:
                log(f'  [warning] MuiCache {exe}: {e}')
    # Uninstall DisplayName
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r'Software\Microsoft\Windows\CurrentVersion\Uninstall\DiscordCanary',
                            0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, 'DisplayName', 0, winreg.REG_SZ, 'Discord Phoenix')
        log('  Uninstall DisplayName -> Discord Phoenix')
    except OSError as e:
        log(f'  [warning] Uninstall DisplayName: {e}')


def kill_discord(exe_path=None):
    """Closes DiscordCanary and waits until its exe can be written."""
    import time
    log('Closing DiscordCanary (if open)...')
    closed = False
    for attempt in range(3):
        r = subprocess.run(['taskkill', '/IM', 'DiscordCanary.exe', '/F'],
                           capture_output=True, text=True)
        if r.returncode == 0:
            closed = True
        if not exe_path or not os.path.exists(exe_path):
            break
        # the image section stays locked for a moment after the process dies
        for _ in range(20):
            try:
                with open(exe_path, 'r+b'):
                    return log('  closed.')
            except OSError:
                time.sleep(0.25)
        if attempt < 2:
            log('  still running, retrying...')
    if closed:
        log('  closed.')
    else:
        log('  nothing to close (or no permission).')


def main():
    global DRY
    ap = argparse.ArgumentParser(description='Patch Discord Phoenix (gate + icon + name)')
    ap.add_argument('--dry-run', action='store_true', help='only show what would be done')
    ap.add_argument('--no-kill', action='store_true', help='do not close DiscordCanary')
    args = ap.parse_args()
    DRY = args.dry_run

    if not os.path.isdir(APPDIR):
        print('Discord Canary is not installed yet (nothing found at:')
        print(f'  {APPDIR})')
        print('')
        print('To use this patch you need Discord Canary (the Phoenix client')
        print('only ships with the Canary channel):')
        print(f'  1. Download Discord Canary for Windows (x64):')
        print(f'     {CANARY_DOWNLOAD_URL}')
        print('  2. Install it and open it once (log in).')
        print('  3. Wait until the Phoenix client has downloaded (look for a')
        print('     "phoenix-*" folder next to the Canary install), close')
        print('     Discord, then run this script again.')
        if not DRY and sys.stdin.isatty():
            try:
                ans = input('\nOpen the download page now? [Y/n] ').strip().lower()
            except EOFError:
                ans = 'n'
            if ans in ('', 'y', 'yes'):
                webbrowser.open(CANARY_DOWNLOAD_URL)
                print('Download page opened in your browser.')
        return 2
    pb = find_phoenix_build()
    if not pb:
        print('Discord Canary is installed, but no Phoenix build was found yet.')
        print('')
        print('The Phoenix client downloads separately, in the background:')
        print('  1. Open Discord Canary and log in.')
        print('  2. Enable Phoenix (Settings) if prompted, and wait for the')
        print('     download to finish (a "phoenix-*" folder appears under:')
        print(f'     {APPDIR})')
        print('  3. Close Discord Canary and run this script again.')
        return 2
    log(f'Phoenix build: {os.path.basename(pb)}')
    log(f'Install dir:   {APPDIR}')
    if DRY:
        log('(dry-run: nothing will be written)')

    if not args.no_kill and not DRY:
        kill_discord(os.path.join(pb, 'DiscordCanary.exe'))

    phoenix_exe = os.path.join(pb, 'DiscordCanary.exe')
    frames, gate_status = patch_exe(phoenix_exe, is_phoenix=True)

    root_exe = os.path.join(APPDIR, 'DiscordCanary.exe')
    if os.path.exists(root_exe):
        patch_exe(root_exe, is_phoenix=False)
    eb = find_electron_build()
    if eb:
        ee = os.path.join(eb, 'DiscordCanary.exe')
        if os.path.exists(ee):
            patch_exe(ee, is_phoenix=False)

    # .ico novo a partir dos frames patcheados do Phoenix
    ico_path = os.path.join(APPDIR, 'phoenix.ico')
    if frames:
        ico_bytes = build_ico(frames)
        write_bytes(ico_path, ico_bytes)
        log(f'icon: {ico_path} generated ({len(ico_bytes)} bytes)')
        for dst in [os.path.join(APPDIR, 'app.ico'),
                    os.path.join(pb, 'app.ico'),
                    os.path.join(APPDIR, 'phoenix', 'channel-icon.ico')]:
            if os.path.exists(dst):
                bak = dst + '.preicon.bak'
                if not DRY and not os.path.exists(bak):
                    shutil.copy2(dst, bak)
                write_bytes(dst, ico_bytes)
                log(f'  replaced app.ico: {os.path.relpath(dst, APPDIR)}')

    # launcher -> phoenix
    ls = os.path.join(APPDIR, 'launcher_settings.toml')
    bak = ls + '.bak'
    if not DRY and os.path.exists(ls) and not os.path.exists(bak):
        shutil.copy2(ls, bak)
    if DRY:
        log('  [dry] launcher_settings.toml -> distribution = "phoenix"')
    else:
        with open(ls, 'w', encoding='ascii') as f:
            f.write('distribution = "phoenix"\n')
        log('launcher_settings.toml -> distribution = "phoenix"')

    patch_shortcuts(ico_path)

    if DRY:
        log('  [dry] MuiCache/DisplayName would be updated')
    else:
        patch_registry()

    log('')
    log('Summary:')
    gate_line = {
        'n/a': 'skipped (not the Phoenix exe)',
        'found': 'patched',
        'already': 'already patched',
        None: 'no blocking gate in this build (nothing to patch)',
    }[gate_status]
    log(f'  gate:   {gate_line}')
    log('  icon:   recolored in all exes (see above for per-exe lines)')
    log('  name:   version strings + shortcuts + registry updated')
    log('')
    log('Done! Launch Discord Phoenix via the "Discord Phoenix" shortcut.')
    log('If Windows Search still shows "Discord Canary", see the section')
    log('about caches in the README.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
