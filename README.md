# Get-Offsets MCP

Servidor MCP para investigação de binários e extração de offsets com origem rastreável.
**Windows EXE/DLL é a prioridade.** APK Android e IPA de desenvolvimento têm importadores
offline. Python 3.11+, SDK oficial MCP 2.x, transporte stdio.

[Configurar pelo formulário do SpikerCode](#integração-com-spikercode).

## Windows: pacote independente de uv e Python

Para Windows 10/11 x64, baixe `get-offsets-0.4.1-windows-x64.zip` em
[Releases](https://github.com/natsongamesoficial551/Get-Offsets/releases/latest).
O [link fixo do pacote Windows](https://github.com/natsongamesoficial551/Get-Offsets/releases/latest/download/get-offsets-windows-x64.zip)
aponta para a distribuição mais recente e pode ser mantido no guia entre atualizações.
O pacote contém o runtime Python e as bibliotecas; não usa o Python gerenciado do uv.

1. Extraia o **ZIP inteiro** para qualquer pasta acessível à sua conta.
2. Mantenha `get-offsets.exe` e a pasta `_internal` juntos.
3. Execute `configurar-mcp.cmd`. Ele exibe o comando com o caminho real da sua pasta e gera `mcp.json`.
4. No SpikerCode: nome `get-offsets`, tipo **Local (comando stdio)** e o comando exibido.
5. Deixe pasta de trabalho e variáveis de ambiente vazias.

Não requer Python, uv, Git ou instalação como administrador para iniciar o servidor.
O Il2CppDumper continua sendo uma ferramenta externa opcional para a extração IL2CPP.
Se mover a pasta extraída, gere novamente a configuração e atualize o comando na IDE.

Essa distribuição elimina a dependência do link de Python do uv envolvida no erro 448.
Não garante execução em todas as máquinas: o alvo é Windows 10/11 x64, e políticas da máquina
podem bloquear programas. O executável não tem assinatura digital. ARM64/x86 e Windows antigos
não estão certificados por esse pacote. O método `uvx` abaixo continua disponível para outros ambientes.

### Atualizar sem mudar o cadastro do SpikerCode

A versão 0.4.1 adiciona leitura ao vivo e mantém o mesmo `get-offsets.exe`, pasta `_internal`,
gerador e campos de integração. Interrompa o servidor antes de substituir os arquivos e extraia
o pacote novo para a **mesma pasta**. Mantendo o caminho, o comando salvo na IDE continua igual.
Não precisa trocar para uv, instalar Python ou adicionar argumentos/variáveis de ambiente.

### Ler memória ao vivo

Use `list_processes` para escolher o PID e `read_process_memory(pid, address, size)` para ler
um endereço virtual conhecido. `address` aceita inteiro decimal ou string hexadecimal como
`"0x1234"`; `size` fica entre 1 e 4096 bytes. Isso lê diretamente o processo atual, sem criar dump.

Confira `status`, `complete`, `bytes_read` e `hex`. Uma leitura parcial retorna apenas os bytes
realmente obtidos, nunca dados zerados para preencher a parte ausente. `access_denied`,
`open_process_failed`, `read_failed` e `partial_read` são resultados possíveis.
A ferramenta solicita somente `PROCESS_VM_READ`, não escreve memória, não muda privilégios
e não contorna proteções. A leitura não identifica o significado de um campo nem garante que
um endereço continuará válido na chamada seguinte. A capacidade `runtime_validation` continua
`false` por esse motivo; `read_process_memory` informa separadamente se a leitura está disponível.

## Cobertura real da versão 0.4

| Entrada | Implementado | Limite |
| --- | --- | --- |
| EXE/DLL Windows PE | Cabeçalhos, imports, exports/IAT, strings, AOB, desassemblagem | Não reconstrói automaticamente todos os objetos internos |
| Unity IL2CPP Windows | Descoberta do par binário/metadados e execução de Il2CppDumper configurado | Depende da compatibilidade do decodificador e de arquivos íntegros da mesma build |
| APK IL2CPP Android | Importação de biblioteca por ABI e metadados, seguida do decodificador | APK deve conter os dois arquivos; não reúne splits automaticamente |
| IPA IL2CPP iOS | Importação de Mach-O fino sem criptografia e metadados, seguida do decodificador | Sem descriptografia, seleção de fat slices ou conexão ao dispositivo |
| Unity Mono, Unreal, Godot e motores próprios | Pistas por arquivos, investigação genérica e importação de snapshots JSON | Sem decodificador de estruturas específico desses motores |
| Processo Windows acessível | Captura de minidump normal ou memória acessível, com limites | Sem elevação, injeção ou contorno de proteção; sem descoberta automática de campos |
| AIR/Flash SWF | FWS/CWS, cabeçalho, tags e localização de blocos DoABC | Não decodifica classes ABC nem reconstrói objetos AIR/JIT |

**Uma extensão `.exe` não torna um jogo automaticamente compatível com extração de objetos.**
O MCP fornece ferramentas para investigar executáveis PE válidos, e um fluxo específico de
dump para IL2CPP. Não promete obter todos os offsets de todos os jogos.
Agora captura processos acessíveis no Windows, mas não comprova a semântica de campos em execução.
Os testes incluídos são sintéticos; nenhum jogo comercial foi certificado nesta versão.

## Brawlhalla / AIR: fluxo de diagnóstico

O Brawlhalla utiliza artefatos Adobe AIR/SWF. Analisar apenas o EXE não revela automaticamente
os campos de objetos da VM. Não use o fluxo IL2CPP sem os artefatos de um jogo desse motor.

1. Atualize o pacote independente para **0.4.1**; a versão 0.3.x não possui captura de processos.
2. Com o jogo aberto, peça `list_processes(name_filter="Brawlhalla")` e escolha o PID correto.
   Launchers podem ter processos filhos; nome/PID não garantem permissão de leitura.
3. Chame `capture_process_dump(pid=PID)` para um minidump normal. Esse modo captura somente
   parte da memória e é apropriado para testar a aquisição inicialmente.
4. Para solicitar mais memória, use `full_memory=true`, `max_megabytes` até 512 e
   `timeout_seconds` até 120. O padrão é 128 MiB/30 segundos. O processo coletor é monitorado;
   limite excedido ou timeout descarta o arquivo parcial. Pode haver ultrapassagem transitória
   do tamanho enquanto o coletor escreve. A captura não encerra o processo alvo.
5. Use `inspect_binary` no `.dmp`, depois `scan_signature`/`read_hex`. Um match dentro de uma
   faixa capturada inclui `runtime_va`; um match em metadados pode ter apenas `file_offset`.
6. Para os arquivos instalados, selecione a pasta, use `discover_build` e `inspect_swf`
   nos SWFs encontrados. Os offsets ABC reportados são posições no SWF descomprimido.

`access_denied` significa que o Windows não autorizou a aquisição. Não há driver, mudança
de segurança, depuração privilegiada, injeção ou contorno de proteção nessa implementação.
`insufficient_disk_space`, `size_limit_exceeded`, `capture_timeout`, `dump_failed` e
`worker_failed` são resultados explícitos. O coletor só é iniciado se houver espaço livre
de ao menos duas vezes o limite solicitado. As entradas do jogo permanecem intactas.

**Um dump capturado não equivale a offsets corretos de vida, coordenadas, entidades ou JIT.**
Esses campos exigem interpretação e validação específicas da build. `runtime_validated`
continua `false`. O mapeamento do minidump descreve o instante capturado, não endereços atuais
ou ponteiros estáveis após reiniciar. A captura não é uma operação atômica do estado do jogo.

A captura e o mapeamento foram testados num processo controlado com um marcador e endereço
conhecidos, incluindo cancelamento por tamanho sem encerrar o alvo. Brawlhalla não estava
disponível no ambiente de desenvolvimento; não existe certificação de funcionamento nessa build.
Referência de formato: [arquivos do Brawlhalla no SteamDB](https://steamdb.info/app/291550/depots/).

## Instalar e conectar — sem caminhos fixos

Instale **uv** uma vez por computador. Ele disponibiliza `uvx`, que prepara o ambiente
Python isolado e as dependências do MCP. Não é necessário clonar o repositório,
criar `.venv`, instalar o MCP no PyPI nem ter Git instalado para o comando abaixo.
A primeira inicialização precisa de internet e pode demorar mais enquanto baixa os pacotes.

No Windows, com WinGet disponível:

```powershell
winget install --id=astral-sh.uv -e
```

Depois de instalar, **feche e abra a IDE** para ela receber o PATH atualizado.
Confira `uvx --version` em um terminal novo. Para outros sistemas ou computadores sem
WinGet, siga a [instalação oficial do uv](https://docs.astral.sh/uv/getting-started/installation/).

O mesmo comando de servidor funciona em Windows, Linux e macOS com uv disponível:

```text
uvx --python 3.13 --from https://github.com/natsongamesoficial551/Get-Offsets/archive/refs/tags/v0.4.1.zip get-offsets
```

A URL fixa a versão 0.4.1. Atualizações futuras usam outra tag, sem trocar de pasta ou usuário.
O uv baixa o pacote do GitHub e gerencia seu cache; não se trata de uma publicação no npm/PyPI.
Se o runtime Python solicitado não estiver disponível, o uv pode baixá-lo conforme suas configurações.
Sem suporte de rede/permissão da máquina, a instalação ainda pode falhar; não há promessa de
compatibilidade com todo sistema operacional ou política corporativa.

## Integração com SpikerCode

### Windows sem uv ou Python externo (recomendado para o erro 448)

Baixe o ZIP na seção Windows acima, extraia tudo e execute `configurar-mcp.cmd`.

> [!TIP]
> **SpikerCode — pacote independente para Windows x64**
>
> **Nome do servidor:** `get-offsets`
>
> **Tipo de conexão:** `Local (comando stdio)`
>
> **Comando e argumentos:** cole a linha entre aspas exibida por `configurar-mcp.cmd`.
> Ela aponta para `get-offsets.exe` na pasta que você escolheu, sem `uvx`, `python` ou `--root`.
>
> **Pasta de trabalho:** deixe vazio.
>
> **Variáveis de ambiente:** deixe vazio.
>
> Clique em **Salvar** e peça à IA para chamar `capabilities`.

O mesmo gerador cria um `mcp.json` com o caminho correto para clientes que aceitam esse formato.

### Alternativa com uv (Windows, Linux e macOS)

Na janela **Adicionar Servidor MCP**, que salva no `opencode.jsonc`, use o card:

> [!TIP]
> **SpikerCode — integração portátil (v0.4.1)**
>
> **Nome do servidor**
> ```text
> get-offsets
> ```
>
> **Tipo de conexão**
> ```text
> Local (comando stdio)
> ```
>
> **Comando e argumentos** — uma linha, igual em todos os computadores com uv:
> ```text
> uvx --python 3.13 --from https://github.com/natsongamesoficial551/Get-Offsets/archive/refs/tags/v0.4.1.zip get-offsets
> ```
>
> **Pasta de trabalho (opcional)**
>
> Deixe vazio.
>
> **Variáveis de ambiente (opcional, CHAVE=VALOR por linha)**
>
> Deixe vazio para usar a pasta automática. Não precisa de token de API do MCP.
>
> Clique em **Salvar**. Depois peça:
>
> Use capabilities do get-offsets. Informe versão, artifact_root e root_selection_enabled.

### Escolher qualquer pasta de análise

O MCP cria automaticamente sua pasta de dados, sem depender de onde a IDE foi aberta:

| Sistema | Pasta padrão |
| --- | --- |
| Windows | `%LOCALAPPDATA%/GetOffsets/artifacts` |
| macOS | `~/Library/Application Support/GetOffsets/artifacts` |
| Linux | `$XDG_DATA_HOME/GetOffsets/artifacts`, ou `~/.local/share/GetOffsets/artifacts` |

Você não precisa criar essas pastas manualmente. Peça à IA:

> Use select_artifact_directory para selecionar a pasta absoluta onde estão meus arquivos.
> Depois confirme capabilities e analise o arquivo pelo caminho relativo dentro dessa pasta.

Por exemplo, quem escolhe `D:/Jogos/Minha build` pode analisar `MeuJogo.exe` sem copiá-lo
para uma pasta com nome fixo. A pasta escolhida precisa existir e estar acessível à sua conta.
A seleção vale somente para a sessão do servidor; reiniciar volta à pasta automática.
Chamadas são serializadas durante a seleção para não misturar raízes em análises simultâneas.

Para fixar uma pasta entre reinícios, acrescente ao comando:

```text
--root "D:/Jogos/Minha build"
```

Ou configure `GET_OFFSETS_ROOT` nas variáveis de ambiente do formulário.
Quando há `--root`/`GET_OFFSETS_ROOT` explícito, `select_artifact_directory` fica bloqueado
para preservar esse limite. O MCP continua rejeitando caminhos fora da raiz selecionada.
A pasta de trabalho da IDE continua opcional em ambos os modos.

### Outros clientes MCP

Clientes que usam `mcpServers` podem usar [examples/mcp.json](examples/mcp.json):

```json
{
  "mcpServers": {
    "get-offsets": {
      "command": "uvx",
      "args": [
        "--python", "3.13",
        "--from", "https://github.com/natsongamesoficial551/Get-Offsets/archive/refs/tags/v0.4.1.zip",
        "get-offsets"
      ]
    }
  }
}
```

O cliente precisa suportar MCP stdio. O provedor do modelo continua configurado no cliente.
Para o decodificador IL2CPP opcional, veja a próxima seção e configure
`GET_OFFSETS_IL2CPP_DUMPER` com o caminho real da instalação local.

### Diagnóstico de instalação

- `uvx` não encontrado: instale uv, confira o PATH e reinicie a IDE.
- Download inicial lento: aguarde o primeiro preparo e ajuste o timeout inicial do cliente se necessário.
- Não encontra o caminho: remova do cadastro antigo os caminhos para `C:/Tools/...` e uma pasta de trabalho inexistente.
- `status: rejected`: veja `error.code` e `recovery`; selecione a pasta correta ou use um caminho relativo à raiz atual.
- Retorno cortado: verifique o limite de saída das ferramentas no cliente. No teste com SpikerCode, 32 KB/200 linhas permitiram os relatórios usados sem corte.

### Instalação manual alternativa

Para quem prefere gerenciar Python e uma cópia local, escolha qualquer pasta para clonar:

```powershell
git clone https://github.com/natsongamesoficial551/Get-Offsets.git
cd Get-Offsets
python -m venv .venv
.venv/Scripts/python -m pip install .
.venv/Scripts/get-offsets
```

No Linux/macOS, use `.venv/bin/python` e `.venv/bin/get-offsets`.
No formulário, informe o caminho absoluto do Python dessa instalação com os argumentos
`-m get_offsets.server`. A pasta de trabalho pode continuar vazia.
Instalações 0.2.x antigas precisam ser atualizadas para usar a inicialização sem `--root`.

## Habilitar a geração de dump IL2CPP

1. Instale uma distribuição confiável do [Il2CppDumper](https://github.com/Perfare/Il2CppDumper)
   e o runtime exigido por essa distribuição. Ela não é incluída nem baixada pelo MCP.
2. No `config.json` da instalação, configure `RequireAnyKey: false`, `DumpMethod: true`,
   `DumpField: true`, `DumpFieldOffset: true` e `DumpMethodOffset: true`.
3. Inicie o servidor com a ferramenta configurada:

```powershell
.venv/Scripts/get-offsets --root C:/artefatos --il2cpp-dumper C:/Tools/Il2CppDumper/Il2CppDumper.exe
```

Para uma distribuição `.dll`, informe `--il2cpp-dumper .../Il2CppDumper.dll`; o servidor usa
`dotnet` disponível no PATH ou um runtime absoluto informado por `--dotnet`.
`GET_OFFSETS_IL2CPP_DUMPER` substitui a opção de caminho.
Na configuração do cliente, acrescente as mesmas opções ao array `args`.

O decodificador é uma dependência externa confiável, executada sem sandbox e sem shell.
A IA não pode selecionar outro executável por uma chamada de ferramenta.
O comando recebe apenas os dois arquivos e uma pasta de saída nova, com stdin fechado e
timeout de 120 segundos. Modo manual/interativo não é automatizado.
Não é feita instalação no telefone, execução do jogo ou remoção de proteções.

## Fluxo Windows: do arquivo ao relatório

1. Coloque os arquivos da mesma instalação/build em `C:/artefatos`.
2. Peça `discover_build` e `analyze_executable` para o EXE. Examine os candidatos e a arquitetura.
3. Para IL2CPP, selecione explicitamente `GameAssembly.dll` e `global-metadata.dat` da mesma build.
4. Chame `run_il2cpp_dump` com os caminhos, nome do jogo e identificação da build.
5. Se o status for `completed`, use o caminho retornado em `query_offsets` e `validate_offsets`.
6. Investigue candidatos com `read_hex`, `scan_signature`, `search_strings` e `disassemble`.
7. Compare snapshots com `compare_offsets` e registre as limitações do resultado.

Exemplo de argumentos de ferramenta, com arquivos que você precisa fornecer:

```json
{"tool":"discover_build","arguments":{}}
{"tool":"analyze_executable","arguments":{"path":"MeuJogo.exe"}}
{"tool":"run_il2cpp_dump","arguments":{"binary_path":"GameAssembly.dll","metadata_path":"MeuJogo_Data/il2cpp_data/Metadata/global-metadata.dat","game":"MeuJogo","build":"1.2.3"}}
```

Sem IL2CPP, `extract_pe_symbols` gera um snapshot dos exports e posições da IAT existentes.
Um slot da IAT não é o código da função importada. Um binário sem esses símbolos retorna
`no_supported_symbols`; o servidor não inventa um dump de suas estruturas internas.

Saídas novas ficam em `_get_offsets/<id>/`: `dump.cs`, `offsets.json` e `build.json` no fluxo
IL2CPP; snapshots de símbolos no fluxo PE; `acquisition.json` nos importadores de pacotes.
O manifesto IL2CPP registra jogo/build, hashes de entradas, ferramenta e configuração,
status e código de saída. Dumps são analisados como dados; scripts gerados não são executados.
Resultados de falha também têm manifesto quando o processo chega à etapa de execução.

## Android e iOS

Para Android, `import_apk(path, abi)` aceita `arm64-v8a`, `armeabi-v7a`, `x86` e `x86_64`.
Seleciona apenas `lib/<abi>/libil2cpp.so` e
`assets/bin/Data/Managed/Metadata/global-metadata.dat`, verifica a arquitetura ELF e o
cabeçalho dos metadados, e retorna os caminhos para `run_il2cpp_dump`.
APKS/XAPK podem ser descobertos, mas não são importados como um conjunto de splits.

Para iOS, `import_ipa(path)` lê `Payload/*.app/Info.plist`, prefere `UnityFramework` quando
presente e exige exatamente um arquivo de metadados em `Data/Managed/Metadata`.
Se houver vários apps, informe `app_directory` retornado pela ferramenta.
Um Mach-O com `cryptid != 0` retorna `encrypted_binary_unsupported`.
Fat/universal binaries exigem seleção prévia de uma arquitetura fora desta versão.
Arquivos IPA de lojas podem não oferecer os artefatos necessários; o alvo suportado é uma
build de desenvolvimento sem criptografia. Não há acesso direto ao dispositivo.

## Ferramentas, recursos e instruções para a IA

| Ferramenta | Função |
| --- | --- |
| `capabilities` | Cobertura, limites e presença do decodificador |
| `list_processes` | Encontrar PIDs Windows por filtro de nome |
| `read_process_memory` | Ler 1..4096 bytes ao vivo de um endereço virtual conhecido |
| `capture_process_dump` | Coleta diagnóstica Windows em processo separado, com limites e manifesto |
| `inspect_swf` | Inspecionar FWS/CWS e localizar blocos ABC, sem inferir campos em memória |
| `discover_build` | Inventário limitado e pistas de motor, sem assumir o pareamento |
| `select_artifact_directory` | Selecionar a pasta de análise da sessão quando a raiz não foi fixada |
| `analyze_executable` | PE, cabeçalho CLR, imports e ponto de entrada |
| `extract_pe_symbols` | Snapshot com exports e slots IAT, associado ao hash do PE |
| `import_apk`, `import_ipa` | Importar somente os artefatos selecionados para uma pasta nova |
| `run_il2cpp_dump` | Executar o decodificador configurado e normalizar sua saída |
| `query_offsets` | Pesquisa paginada em `dump.cs` ou snapshot JSON |
| `validate_offsets` | Identidade da build e mapeamento estático para bytes do arquivo |
| `compare_offsets` | Adições, remoções e alterações por identidade do símbolo |
| `inspect_binary` | Layout PE, ELF ou Mach-O fino; arquivo bruto quando não reconhecido |
| `scan_signature` | AOB com `??`, matches sobrepostos e detecção de ambiguidade |
| `read_hex`, `resolve_rel32` | Leitura por posição e cálculo relativo assinado de 32 bits |
| `search_strings` | Busca case-insensitive no subconjunto ASCII e UTF-16LE imprimível |
| `disassemble` | Capstone x86/x64/ARM64/ARM/Thumb; arquitetura automática quando reconhecida |

Recursos: `offsets://workflow` e `offsets://snapshot-schema`.
Prompts: `analyze_artifact` e `compare_builds`.
As instruções exigem evidências, distinguem tipos de endereço e orientam a IA a tratar
nomes, comentários, strings e logs como dados não confiáveis.
Essas instruções melhoram o fluxo; não garantem que um modelo siga todas elas.

## O que a validação prova

`validate_offsets` verifica o hash do binário quando registrado no snapshot e se há bytes
correspondentes ao endereço. Relata `build_mismatch`, `unresolved_zero_rva`,
`dump_address_disagreement`, `not_file_backed` e outros estados explícitos.
Campos retornam `requires_object_layout`: sua posição no objeto não pode ser comprovada
por um mapeamento de seções do executável.

`mapped` significa apenas que há bytes no arquivo. Não comprova semântica do símbolo,
identidade da função nem funcionamento em execução. `runtime_validated` continua `false`.
Padrões únicos e instruções decodificadas também não estabelecem essas propriedades.

- PE: RVA relativo ao módulo; `preferred_va` usa a base preferencial, não a base real sob ASLR.
- ELF: `link_va` é um endereço de link; o endereço real exige o load bias.
- Mach-O: os segmentos expõem `link_va`; o endereço real exige o slide.
- Snapshots gerados por Il2CppDumper registram o modelo de endereço: PE RVA, ELF VA,
  Mach-O relativo a `__TEXT`. Não se assume essa convenção para dumps importados sem manifesto.
- Minidumps Windows possuem mapeamento de faixas capturadas para `runtime_va`; dumps brutos
  sem esse contêiner continuam tendo somente posições no arquivo.

## Snapshot de intercâmbio

```json
{
  "schema_version": 1,
  "entries": [
    {"owner": "Demo.Player", "name": "health", "kind": "field_offset", "value": 24}
  ]
}
```

Tipos: `field_offset`, `rva`, `file_offset`, `va`; valores inteiros sem sinal de 64 bits.
Identidade: `(owner, name, kind)`; métodos usam a assinatura completa.
Duplicatas são rejeitadas. O objeto opcional `build` precisa conter `binary.sha256`.
Nos resultados, o hash `source` é do arquivo efetivamente lido.
Mudanças de assinatura aparecem como remoção e adição; não há correspondência semântica.

## Limites operacionais

512 MiB por artefato; 32 MiB por dump de texto; 100000 registros por snapshot;
1000 resultados por página; 4096 bytes por leitura/desassemblagem.
APK/IPA: até 20000 membros e 512 MiB expandidos nos arquivos selecionados.
Os importadores rejeitam caminhos inseguros, duplicatas e links selecionados.
Somente arquivos dentro da raiz configurada são acessíveis, após resolver links.
Novas saídas não substituem os arquivos originais. Mantenha as entradas estáveis durante a análise.
Busca de strings inspeciona os primeiros 8192 bytes de cada sequência imprimível; não é busca Unicode geral.
O limite de descoberta inclui diretórios visitados. Os inventários retornam prévias limitadas.

## Testar

```powershell
python -m pip install -e ".[dev]"
python -m ruff check .
python -m pytest -q
```

Testes sintéticos cobrem protocolo MCP e subprocesso stdio, PE/ELF/Mach-O, APK/IPA,
hashes, snapshots, arquitetura, limites, falhas e timeout do adaptador.
O teste do fluxo IL2CPP usa um **decodificador simulado**, não um jogo real nem prova de
compatibilidade com uma versão real do Il2CppDumper. A CI roda em Windows/Linux e Python 3.11/3.13.

Para conferir as quatro entradas de exemplo sem decodificador:
inicie com `--root ./examples/artifacts`, consulte `dump.cs` e compare com `build-v2.json`.

Referências: [MCP SDK](https://github.com/modelcontextprotocol/python-sdk),
[Il2CppDumper e sua interface CLI](https://github.com/Perfare/Il2CppDumper#command-line),
[Capstone](https://www.capstone-engine.org/lang_python.html).
