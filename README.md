# discord-phoenix-patch

Remove a tela **"No Access — This account does not have access to Phoenix"** do Discord Phoenix (o cliente Rust do Discord Canary) e troca ícone/nome para **Discord Phoenix**.

![antes/depois](https://img.shields.io/badge/plataforma-Windows-0078D6) ![python](https://img.shields.io/badge/Python-3.8%2B-3776AB)

## O problema

O Phoenix é distribuído em rollout gradual. Quem não está no experimento `2026-12-phoenix-app-access-desktop` vê a tela de bloqueio:

> **No Access** — This account does not have access to Phoenix. Switch back to keep using Discord.

O bloqueio é **client-side**: o servidor aceita a conexão normalmente (o log mostra gateway `READY` e mensagens carregando); quem barra é uma função do próprio app (`access_gate.rs` → `is_access_gate_blocked`) que consulta a variante do experimento e, se não for a variante liberada, troca a UI pela tela de "No Access" e dispara o analytics `desktop_access_gate_blocked`.

## O que o script faz

1. Localiza sua instalação em `%LOCALAPPDATA%\DiscordCanary` e a build atual do Phoenix (`install-state/phoenix.toml`).
2. Fecha o DiscordCanary (use `--no-kill` para fechar manualmente).
3. **Patch do gate**: encontra a função `is_access_gate_blocked` sozinho — via xref para a string `desktop_access_gate_blocked`, limites da função no `.pdata` e o prólogo característico (`sub rsp,28; cmp dword [rcx+0x100],3`) — e troca o início dela por `xor eax,eax; ret` (sempre retorna "não bloqueado"). Sem offsets fixos: funciona em builds diferentes.
4. **Ícone**: recolore os frames do ícone embutido nos exes (launcher, Electron e Phoenix) com um gradiente vermelho→laranja (o Clyde branco é mantido), sem mudar tamanho de nada. Gera um `phoenix.ico` e substitui as cópias de `app.ico`.
5. **Nome**: troca `Discord Canary` por `DiscordPhoenix` no `ProductName`/`FileDescription` dos exes, renomeia os atalhos para **Discord Phoenix** (Desktop e Menu Iniciar) já com o ícone novo, e ajusta `MuiCache`/`DisplayName` no registro.
6. Força `distribution = "phoenix"` no `launcher_settings.toml`, para o launcher abrir sempre o Phoenix.

Backups automáticos: cada exe ganha `<nome>.orig` e os `.ico` ganham `.preicon.bak` (uma vez só). Para reverter, restaure os backups.

## Como usar

Requisitos: Windows 10/11, Discord Canary instalado, Python 3.8+.

```powershell
# feche o Discord Canary antes (o script fecha por você, sem --no-kill)
py patch.py
```

Modos:

```powershell
py patch.py --dry-run   # mostra o que seria feito, sem escrever nada
py patch.py --no-kill   # não fecha o Discord automaticamente
```

Depois é só abrir o atalho **Discord Phoenix**.

## O nome na busca do Windows

O ícone muda em todo lugar na hora. O **texto** na busca/Iniciar do Windows pode continuar mostrando "Discord Canary" por um tempo, porque o Windows mantém um cache próprio do nome do app (AppResolver + `AppsIndex.db` do SearchHost) que foi gravado na instalação/atualização — antes do patch. Para forçar a atualização:

1. Feche o Discord Phoenix completamente.
2. Apague os atalhos `Discord Canary.lnk` que o launcher recria a cada abertura (Desktop, Menu Iniciar) — ou crie uma **pasta** com esse nome no lugar (o launcher não consegue recriar o arquivo por cima de uma pasta; uma pasta não é lida como atalho pelo resolver).
3. Com `explorer`, `SearchHost`, `StartMenuExperienceHost`, `ShellExperienceHost`, `TextInputHost`, `backgroundTaskHost` e `RuntimeBroker` parados (Gerenciador de Tarefas → Finalizar tarefa), apague:
   - `%LOCALAPPDATA%\Microsoft\Windows\Caches\{3DA71D5A-20CC-432F-A115-DFE92379E91F}*.db`
   - `%LOCALAPPDATA%\Packages\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\LocalState\Search\AppsIndex.db` (+ `-wal`/`-shm`)
4. Reabra o Explorer e pesquise de novo.

Na próxima atualização do Discord o nome também deve virar sozinho, porque os exes já estarão registrados como Phoenix.

## Atualizações apagam o patch

Toda atualização do Phoenix/Electron sobrescreve os exes e apaga gate, ícone e nome. É só rodar `py patch.py` de novo. Se numa build futura o script disser "gate: NÃO localizado", a função mudou de forma — aí precisa remapear (o método está descrito acima, na função `find_gate_patch_offset` do script).

## Efeito colateral conhecido

Os exes modificados perdem a assinatura Authenticode. Consequência prática: o **Krisp** (supressão de ruído) se recusa a ligar porque o host não está mais assinado pela Discord ("host not verified as signed by Discord") — fica a supressão padrão. O resto do app funciona normalmente.

## Aviso

Projeto sem afiliação com a Discord Inc. Modificar o cliente pode violar os Termos de Serviço; use por sua conta e risco. Os patches são locais (só o seu PC) — nada é enviado para servidor nenhum além do tráfego normal do próprio app.
