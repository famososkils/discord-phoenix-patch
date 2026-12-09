#!/usr/bin/env python3
"""
discord-phoenix-patch
=====================
Remove o gate de acesso do Discord Phoenix (cliente Rust do Discord Canary)
e troca ícone/nome para "Discord Phoenix".

O que faz:
  1. Localiza o DiscordCanary instalado (%LOCALAPPDATA%\\DiscordCanary) e a
     build atual do Phoenix (install-state/phoenix.toml).
  2. Fecha o DiscordCanary (pode ser desligado com --no-kill).
  3. Patcheia a função `is_access_gate_blocked` no exe do Phoenix:
     ela passa a retornar sempre `false` (0), então a tela
     "No Access / This account does not have access to Phoenix" nunca aparece.
     A função é localizada sozinha (xref para a string
     `desktop_access_gate_blocked` + prólogo característico), então
     funciona em builds diferentes sem offsets fixos.
  4. Recolore os frames do ícone embutido nos exes (launcher raiz, Electron
     e Phoenix) com um gradiente vermelho->laranja (Phoenix), mantendo os
     tamanhos exatos (patch nos bytes dos frames BMP).
  5. Troca `Discord Canary` por `DiscordPhoenix` no version resource
     (ProductName/FileDescription) dos exes.
  6. Gera `phoenix.ico` (mesmo visual) e substitui as cópias de `app.ico`.
  7. Renomeia atalhos "Discord Canary" -> "Discord Phoenix" (Desktop e
     Menu Iniciar) e aponta o ícone deles para o novo.
  8. Força `distribution = "phoenix"` no launcher_settings.toml para o
     launcher abrir sempre o Phoenix.
  9. Ajusta MuiCache (FriendlyAppName) e o DisplayName no registro
     (Programas instalados) para ajudar no nome exibido pelo Windows.

Backups: cada exe ganha `<nome>.orig` (uma vez só) e os .ico ganham
`.preicon.bak`. Para reverter, restaure os backups.

Uso:
  py patch.py            # aplica tudo
  py patch.py --dry-run  # só mostra o que faria, sem escrever nada
  py patch.py --no-kill  # não fecha o Discord (feche manualmente antes)

Requer: Windows 10/11 + Python 3.8+ (só stdlib). Rode com o Discord fechado.

Aviso: toda atualização do Phoenix sobrescreve o exe e apaga o patch —
rode este script de novo depois de atualizar. O exe modificado perde a
assinatura Authenticode (o Krisp pode desativar a supressão de ruído
por causa disso). Uso por sua conta e risco. Projeto não afiliado à Discord.
"""

import argparse
import os
import re
import shutil
import struct
import subprocess
import sys

APPDIR = os.path.join(os.environ.get('LOCALAPPDATA', ''), 'DiscordCanary')
PHOENIX_GRADIENT_TOP = (255, 59, 0)     # vermelho (topo)
PHOENIX_GRADIENT_BOTTOM = (255, 176, 0) # laranja (base)
FRAME_SIZES = {16: 1128, 32: 4264, 48: 9640, 256: 270376}
DRY = False


def log(*a):
    print(*a, flush=True)


def parse_pe(data):
    """Retorna dict com imagebase e seções [(name, rva, rawptr, rawsize)]."""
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
    """Localiza o offset da função is_access_gate_blocked no exe do Phoenix.

    Estratégia:
      1. Acha a string do evento de analytics `desktop_access_gate_blocked`.
      2. Acha o único `lea rip+disp` que a referencia (dentro da função do gate).
      3. Pega os limites da função via .pdata.
      4. Dentro dela, acha as chamadas (E8 rel32); a função alvo do gate é a
         que começa com `sub rsp,28; cmp dword [rcx+0x100], 3`
         (48 83 EC 28 83 B9 00 01 00 00 03) — esse é o is_blocked.
    Retorna (file_offset, status) onde status é 'found' | 'already' | None.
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

    # função dona do xref via .pdata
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

    prologue = bytes.fromhex('4883ec2883b90001000003')  # sub rsp,28; cmp [rcx+0x100],3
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
        if data[tgt_fo:tgt_fo+len(prologue)] == prologue:
            return tgt_fo, 'found'
        if data[tgt_fo:tgt_fo+3] == already:
            return tgt_fo, 'already'
    return None, None


def recolor_frame(buf, frame_off, w):
    """Recolore um frame BMP de ícone (32bpp) in-place dentro de bytearray."""
    hdr = struct.unpack_from('<IiiHH', buf, frame_off)
    bisize, bw, bh, planes, bpp = hdr
    assert bisize == 40 and bw == w and bh == 2 * w and planes == 1 and bpp == 32, \
        f'frame header inesperado em {hex(frame_off)}: {hdr}'
    h = w
    stride = w * 4
    pix_start = frame_off + 40
    top, bot = PHOENIX_GRADIENT_TOP, PHOENIX_GRADIENT_BOTTOM
    for row in range(h):  # linhas BMP são bottom-up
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
                continue  # mantém o Clyde branco
            buf[o], buf[o+1], buf[o+2] = col[2], col[1], col[0]


def find_icon_frames(data, secs):
    """Acha o grupo contíguo de frames 16/32/48/256 na seção .rsrc."""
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
    # valida contiguidade (frames empacotados em ordem)
    if not (offsets[32] == offsets[16] + FRAME_SIZES[16] and
            offsets[48] == offsets[32] + FRAME_SIZES[32] and
            offsets[256] == offsets[48] + FRAME_SIZES[48]):
        # fallback: usa o maior offset de 16 como âncora e confere os headers
        pass
    return [(offsets[w], w) for w in (16, 32, 48, 256)]


def build_ico(frames_bytes):
    """Monta um .ico a partir dos 4 frames BMP (16/32/48/256)."""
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
        log(f'  [dry] escreveria {path} ({len(data_bytes)} bytes)')
        return
    with open(path, 'wb') as f:
        f.write(data_bytes)


def find_phoenix_build():
    """Versão atual do Phoenix via install-state/phoenix.toml (fallback: maior pasta)."""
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
    """Aplica gate (só Phoenix), ícone e version strings num exe. Retorna frames (se Phoenix)."""
    log(f'-- {os.path.relpath(path, APPDIR)}')
    data = open(path, 'rb').read()
    _ib, secs = parse_pe(data)
    imagebase = _ib
    out = bytearray(data)
    frames_bytes = None

    if is_phoenix:
        fo, status = find_gate_patch_offset(data, secs, imagebase)
        if status == 'found':
            log(f'   gate: is_blocked @ file offset {hex(fo)} -> xor eax,eax; ret')
            if not DRY:
                out[fo:fo+3] = bytes.fromhex('31c0c3')
            else:
                log('   [dry] patch do gate seria aplicado')
        elif status == 'already':
            log('   gate: já patcheado (ok)')
        else:
            log('   gate: NÃO localizado nesta build (procure atualização do script)')

    frames = find_icon_frames(data, secs)
    if frames:
        frames_bytes = []
        for fo2, w in frames:
            recolor_frame(out, fo2, w)
            frames_bytes.append((w, bytes(out[fo2:fo2+FRAME_SIZES[w]])))
        log(f'   ícone: {len(frames)} frames recoloridos')
    else:
        log('   ícone: frames não localizados (pulando)')

    old = 'Discord Canary'.encode('utf-16-le')
    new = 'DiscordPhoenix'.encode('utf-16-le')
    cnt = bytes(out).count(old)
    if cnt:
        out = bytearray(bytes(out).replace(old, new))
        log(f'   versão: {cnt} ocorrências "Discord Canary" -> "DiscordPhoenix"')
    else:
        log('   versão: já está como DiscordPhoenix')

    if not DRY:
        backup_once(path)
        with open(path, 'wb') as f:
            f.write(bytes(out))
    else:
        log('   [dry] exe seria reescrito')
    return frames_bytes


def patch_shortcuts(ico_path):
    """Renomeia atalhos e troca ícone/descrição via WScript.Shell (PowerShell)."""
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
      $s.Save()
      if($name -eq "Discord Canary.lnk"){
        $np = Join-Path $d "Discord Phoenix.lnk"
        if(Test-Path $np){ Remove-Item $np -Force }
        Move-Item $p $np -Force
        Write-Host "renomeado: $np"
      } else {
        Write-Host "atualizado: $p"
      }
    }
  }
}
'''
    script = script.replace('__ICO__', ico_path.replace('\\', '\\\\'))
    if DRY:
        log('  [dry] atalhos seriam renomeados/atualizados via PowerShell')
        return
    r = subprocess.run(['powershell', '-NoProfile', '-Command', script],
                       capture_output=True, text=True)
    for line in (r.stdout or '').splitlines():
        log('  ' + line.strip())
    if r.returncode != 0:
        log('  [aviso] falha ao atualizar atalhos:', (r.stderr or '').strip()[:200])


def patch_registry():
    try:
        import winreg
    except ImportError:
        log('  [aviso] winreg indisponível (script é para Windows)')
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
                log(f'  [aviso] MuiCache {exe}: {e}')
    # Uninstall DisplayName
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r'Software\Microsoft\Windows\CurrentVersion\Uninstall\DiscordCanary',
                            0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, 'DisplayName', 0, winreg.REG_SZ, 'Discord Phoenix')
        log('  Uninstall DisplayName -> Discord Phoenix')
    except OSError as e:
        log(f'  [aviso] Uninstall DisplayName: {e}')


def kill_discord():
    log('Fechando o DiscordCanary (se estiver aberto)...')
    r = subprocess.run(['taskkill', '/IM', 'DiscordCanary.exe', '/F'],
                       capture_output=True, text=True)
    if r.returncode == 0:
        log('  fechado.')
    else:
        log('  nada para fechar (ou sem permissão).')


def main():
    global DRY
    ap = argparse.ArgumentParser(description='Patch Discord Phoenix (gate + ícone + nome)')
    ap.add_argument('--dry-run', action='store_true', help='só mostra o que seria feito')
    ap.add_argument('--no-kill', action='store_true', help='não fecha o DiscordCanary')
    args = ap.parse_args()
    DRY = args.dry_run

    if not os.path.isdir(APPDIR):
        print(f'ERRO: não encontrei {APPDIR} (Discord Canary não instalado?)')
        return 1
    pb = find_phoenix_build()
    if not pb:
        print('ERRO: nenhuma build phoenix-* encontrada.')
        return 1
    log(f'Phoenix build: {os.path.basename(pb)}')
    log(f'Install dir:   {APPDIR}')
    if DRY:
        log('(dry-run: nada será escrito)')

    if not args.no_kill and not DRY:
        kill_discord()

    phoenix_exe = os.path.join(pb, 'DiscordCanary.exe')
    frames = patch_exe(phoenix_exe, is_phoenix=True)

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
        log(f'ícone: {ico_path} gerado ({len(ico_bytes)} bytes)')
        for dst in [os.path.join(APPDIR, 'app.ico'),
                    os.path.join(pb, 'app.ico'),
                    os.path.join(APPDIR, 'phoenix', 'channel-icon.ico')]:
            if os.path.exists(dst):
                bak = dst + '.preicon.bak'
                if not DRY and not os.path.exists(bak):
                    shutil.copy2(dst, bak)
                write_bytes(dst, ico_bytes)
                log(f'  app.ico substituído: {os.path.relpath(dst, APPDIR)}')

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
        log('  [dry] MuiCache/DisplayName seriam atualizados')
    else:
        patch_registry()

    log('')
    log('Pronto! Abra o Discord Phoenix pelo atalho "Discord Phoenix".')
    log('Se a busca do Windows ainda mostrar "Discord Canary", veja a seção')
    log('sobre caches no README.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
