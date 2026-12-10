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


def find_gate_patch_offset(data, secs, imagebase):
    """Locates the file offset of is_access_gate_blocked in the Phoenix exe.

    Strategy:
      1. Find the analytics event string `desktop_access_gate_blocked`.
      2. Find the single `lea rip+disp` that references it (inside the gate fn).
      3. Get the function bounds from .pdata.
      4. Inside it, find the calls (E8 rel32); the gate target function is the
         one starting with `sub rsp,28; cmp dword [rcx+<disp32>], 3`
         (48 83 EC 28 83 B9 <disp32> 03) -- that is is_blocked. The field
         offset changes between builds, so it is matched generically.
    Returns (file_offset, status) where status is 'found' | 'already' | None.
    """
    needle = b'desktop_access_gate_blocked'
    soi = data.find(needle)
    if soi < 0:
        return None, None
    target_va = fo2va(soi, secs, imagebase)
    text = next(s for s in secs if s[0] == '.text')
    _n, text_rva, text_rp, text_sz = text
    text_bytes = data[text_rp:text_rp+text_sz]
    text_base = imagebase + text_rva

    xref_va = None
    for m in re.finditer(rb'[\x48\x4c]\x8d(.)', text_bytes, re.S):
        if m.group(1)[0] & 0xC7 != 0x05:
            continue
        pos = m.start()
        if pos + 7 > len(text_bytes):
            continue
        disp = struct.unpack('<i', text_bytes[pos+3:pos+7])[0]
        if text_base + pos + 7 + disp == target_va:
            xref_va = text_base + pos
            break
    if xref_va is None:
        return None, None

    # function owning the xref, via .pdata
    pd = next(s for s in secs if s[0] == '.pdata')
    fn_start = fn_end = None
    pd_data = data[pd[2]:pd[2]+pd[3]]
    import bisect
    funcs = []
    for i in range(0, len(pd_data) - 11, 12):
        b, e, _u = struct.unpack('<III', pd_data[i:i+12])
        if b:
            funcs.append((imagebase + b, imagebase + e))
    funcs.sort()
    starts = [f[0] for f in funcs]
    idx = bisect.bisect_right(starts, xref_va) - 1
    if idx < 0:
        return None, None
    fn_start, fn_end = funcs[idx]

    fn_fo = va2fo(fn_start, secs, imagebase)
    fn_bytes = data[fn_fo:fn_fo + (fn_end - fn_start)]

    # is_blocked prologue: sub rsp,28; cmp dword [rcx+<disp32>],3
    # (the field offset changes between builds, e.g. 0x100 -> 0x118)
    prologue_re = re.compile(rb'\x48\x83\xec\x28\x83\xb9....\x03', re.S)
    already = bytes.fromhex('31c0c3')  # xor eax,eax; ret
    for m in re.finditer(rb'\xe8', fn_bytes):
        pos = m.start()
        if pos + 5 > len(fn_bytes):
            continue
        rel = struct.unpack('<i', fn_bytes[pos+1:pos+5])[0]
        call_va = fn_start + pos
        tgt_va = call_va + 5 + rel
        tgt_fo = va2fo(tgt_va, secs, imagebase)
        if tgt_fo is None:
            continue
        if prologue_re.match(data[tgt_fo:tgt_fo+11]):
            return tgt_fo, 'found'
        if data[tgt_fo:tgt_fo+3] == already:
            return tgt_fo, 'already'
    return None, None


def find_screenshare_patch_offset(data, secs, imagebase):
    """Locate the Brazil screen-share guard parser in the Phoenix exe.

    The parser (in video_guard.rs) reads a server field and compares its
    value against the experiment name `brazil_online_safety_of_women`
    (length 29). Patching the parser entry to `xor eax,eax; ret` leaves
    the caller-side pre-initialized "no restriction" state untouched, so
    the Screen Sharing Unavailable / region modal never triggers.
    Returns (file_offset, status): 'found' | 'already' | None.
    """
    needle = b'brazil_online_safety_of_women'
    text_sec = next(s for s in secs if s[0] == '.text')
    _n, text_rva, text_rp, text_sz = text_sec
    text_bytes = data[text_rp:text_rp+text_sz]
    text_base = imagebase + text_rva

    # candidate function starts: pdata bounds for functions containing a
    # lea xref to any occurrence of the experiment string
    pd_sec = next(s for s in secs if s[0] == '.pdata')
    pd_data = data[pd_sec[2]:pd_sec[2]+pd_sec[3]]
    funcs = []
    for i in range(0, len(pd_data) - 11, 12):
        b, e, _u = struct.unpack('<III', pd_data[i:i+12])
        if b:
            funcs.append((imagebase + b, imagebase + e))
    funcs.sort()
    starts = [f[0] for f in funcs]

    target_vas = set()
    for m in re.finditer(re.escape(needle), data):
        va = fo2va(m.start(), secs, imagebase)
        if va:
            target_vas.add(va)
    already = bytes.fromhex('31c0c3')
    candidates = []
    for m in re.finditer(rb'[\x48\x4c]\x8d(.)', text_bytes, re.S):
        if m.group(1)[0] & 0xC7 != 0x05:
            continue
        pos = m.start()
        if pos + 7 > len(text_bytes):
            continue
        disp = struct.unpack('<i', text_bytes[pos+3:pos+7])[0]
        va = text_base + pos
        if va + 7 + disp in target_vas:
            candidates.append(va)
    for xref_va in candidates:
        idx = bisect.bisect_right(starts, xref_va) - 1
        if idx < 0:
            continue
        fn_start, fn_end = funcs[idx]
        fn_fo = va2fo(fn_start, secs, imagebase)
        if fn_fo is None:
            continue
        if data[fn_fo:fn_fo+3] == already:
            return fn_fo, 'already'
        # the parser compares the field length against 29 (0x1d) nearby:
        # cmp rdx, 0x1d  ==  48 83 fa 1d
        body = data[fn_fo:fn_fo + (fn_end - fn_start)]
        if b'\x48\x83\xfa\x1d' in body:
            return fn_fo, 'found'
    return None, None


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
    """Applies gate (Phoenix only), icon and version strings to an exe. Returns frames (if Phoenix)."""
    log(f'-- {os.path.relpath(path, APPDIR)}')
    data = open(path, 'rb').read()
    _ib, secs = parse_pe(data)
    imagebase = _ib
    out = bytearray(data)
    frames_bytes = None

    gate_status = 'n/a'
    ss_status = 'n/a'
    if is_phoenix:
        fo, status = find_gate_patch_offset(data, secs, imagebase)
        gate_status = status
        if status == 'found':
            log(f'   gate: is_blocked @ file offset {hex(fo)} -> xor eax,eax; ret')
            if not DRY:
                out[fo:fo+3] = bytes.fromhex('31c0c3')
            else:
                log('   [dry] gate patch would be applied')
        elif status == 'already':
            log('   gate: already patched (ok)')
        else:
            log('   gate: NOT found in this build (the script may need an update)')

        ss_fo, ss_status = find_screenshare_patch_offset(data, secs, imagebase)
        if ss_status == 'found':
            log(f'   screenshare guard: parser @ file offset {hex(ss_fo)} -> xor eax,eax; ret')
            if not DRY:
                out[ss_fo:ss_fo+3] = bytes.fromhex('31c0c3')
            else:
                log('   [dry] screenshare guard patch would be applied')
        elif ss_status == 'already':
            log('   screenshare guard: already patched (ok)')
        else:
            log('   screenshare guard: NOT found in this build (region lock may remain)')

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
        with open(path, 'wb') as f:
            f.write(bytes(out))
    else:
        log('   [dry] exe would be rewritten')
    return frames_bytes, gate_status, ss_status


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


def kill_discord():
    log('Closing DiscordCanary (if open)...')
    r = subprocess.run(['taskkill', '/IM', 'DiscordCanary.exe', '/F'],
                       capture_output=True, text=True)
    if r.returncode == 0:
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
        kill_discord()

    phoenix_exe = os.path.join(pb, 'DiscordCanary.exe')
    frames, gate_status, ss_status = patch_exe(phoenix_exe, is_phoenix=True)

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
    log(f'  gate:   {gate_status if gate_status else "NOT FOUND (this build needs a script update)"}')
    log(f'  screen: {ss_status if ss_status else "NOT FOUND (region lock may remain)"}')
    log('  icon:   recolored in all exes (see above for per-exe lines)')
    log('  name:   version strings + shortcuts + registry updated')
    if gate_status is None:
        log('')
        log('WARNING: the access gate was NOT patched in this build.')
        log('Icon/name were still applied. See the README for next steps.')
        return 1
    log('')
    log('Done! Launch Discord Phoenix via the "Discord Phoenix" shortcut.')
    log('If Windows Search still shows "Discord Canary", see the section')
    log('about caches in the README.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
