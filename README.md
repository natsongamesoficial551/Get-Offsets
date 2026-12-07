# Get-Offsets MCP

Servidor MCP para investigação de binários e extração de offsets com origem rastreável.
**Windows EXE/DLL é a prioridade.** APK Android e IPA de desenvolvimento têm importadores
offline. Python 3.11+, SDK oficial MCP 2.x, transporte stdio.

[Configurar pelo formulário do SpikerCode](#integração-com-spikercode).

## Cobertura real da versão 0.2

| Entrada | Implementado | Limite |
| --- | --- | --- |
| EXE/DLL Windows PE | Cabeçalhos, imports, exports/IAT, strings, AOB, desassemblagem | Não reconstrói automaticamente todos os objetos internos |
| Unity IL2CPP Windows | Descoberta do par binário/metadados e execução de Il2CppDumper configurado | Depende da compatibilidade do decodificador e de arquivos íntegros da mesma build |
| APK IL2CPP Android | Importação de biblioteca por ABI e metadados, seguida do decodificador | APK deve conter os dois arquivos; não reúne splits automaticamente |
| IPA IL2CPP iOS | Importação de Mach-O fino sem criptografia e metadados, seguida do decodificador | Sem descriptografia, seleção de fat slices ou conexão ao dispositivo |
| Unity Mono, Unreal, Godot e motores próprios | Pistas por arquivos, investigação genérica e importação de snapshots JSON | Sem decodificador de estruturas específico desses motores |

**Uma extensão `.exe` não torna um jogo automaticamente compatível com extração de objetos.**
O MCP fornece ferramentas para investigar executáveis PE válidos, e um fluxo específico de
dump para IL2CPP. Não promete obter todos os offsets de todos os jogos.
Não captura memória de processos nem comprova comportamento em execução.
Os testes incluídos são sintéticos; nenhum jogo comercial foi certificado nesta versão.

## Instalar e conectar

```powershell
git clone https://github.com/natsongamesoficial551/Get-Offsets.git
cd Get-Offsets
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"
.venv/Scripts/get-offsets --root C:/artefatos
```

No Linux/macOS, use `.venv/bin/python` e `.venv/bin/get-offsets`.
A pasta de artefatos precisa existir. O servidor aguarda mensagens MCP em stdin.
`GET_OFFSETS_ROOT` também configura a raiz. Os caminhos das ferramentas são relativos a ela.

Exemplo para clientes que usam `mcpServers`; substitua os caminhos absolutos:

```json
{
  "mcpServers": {
    "get-offsets": {
      "command": "C:/caminho/Get-Offsets/.venv/Scripts/get-offsets.exe",
      "args": ["--root", "C:/artefatos"]
    }
  }
}
```

Qualquer cliente com MCP stdio pode chamar as ferramentas; suporte a prompts e recursos varia.
O MCP não precisa de chave de API. O provedor do modelo é configurado no cliente.

## Integração com SpikerCode

Use a janela **Adicionar Servidor MCP**, que salva a configuração no `opencode.jsonc`.
O exemplo abaixo considera o projeto instalado em `C:\Tools\Get-Offsets` e os arquivos
para análise em `C:\GameArtifacts`. Se usar outras pastas, ajuste os caminhos nos campos.

> [!TIP]
> **SpikerCode — Adicionar Servidor MCP**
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
> **Comando e argumentos** — cole tudo em uma linha:
> ```text
> C:\Tools\Get-Offsets\.venv\Scripts\python.exe -m get_offsets.server --root C:\GameArtifacts
> ```
>
> **Pasta de trabalho (opcional)**
>
> Deixe vazio. O comando usa caminhos absolutos e funciona sem definir uma pasta de trabalho.
>
> **Variáveis de ambiente (opcional, CHAVE=VALOR por linha)**
>
> Deixe vazio inicialmente. Não é necessário token de API para o MCP.
>
> Clique em **Salvar** e habilite o servidor, caso apareça um interruptor.
> Depois, peça à IA:
>
> Use a ferramenta capabilities do servidor get-offsets e informe a versão e se está conectado.

<details>
<summary>Primeira instalação no Windows, nos caminhos usados pelo card</summary>

Com Git e Python 3.11 ou superior instalados, execute no PowerShell:

```powershell
New-Item -ItemType Directory -Force C:\Tools, C:\GameArtifacts | Out-Null
git clone https://github.com/natsongamesoficial551/Get-Offsets.git C:\Tools\Get-Offsets
Set-Location C:\Tools\Get-Offsets
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
```

Se o repositório já estiver clonado nessa pasta, use a instalação existente.
O comando do formulário precisa apontar para o Python do ambiente `.venv` instalado.

</details>

O formulário cadastra o comando que inicia o servidor; a instalação Python acima precisa
estar concluída. A própria IDE inicia o MCP, sem exigir outro terminal aberto.
A resposta de `capabilities` deve indicar a versão `0.2.1` nesta versão do projeto.
Nas ferramentas, use caminhos relativos a `C:\GameArtifacts`, como `MeuJogo/GameAssembly.dll`.

Se aparecer **O sistema não pode encontrar o caminho especificado**, confira se a instalação
foi concluída e se existem tanto `C:\Tools\Get-Offsets\.venv\Scripts\python.exe` quanto
`C:\GameArtifacts`. Deixar a pasta de trabalho vazia não cria esses caminhos automaticamente.

Se a conexão funciona mas uma ferramenta rejeita o arquivo, verifique `artifact_root` em
`capabilities`. Por exemplo, com raiz `C:\GameArtifacts`, um EXE em `AppData` precisa primeiro
ser copiado para essa raiz com as ferramentas de arquivos do cliente. Depois use um caminho
como `MeuJogo/MeuJogo.exe`. Uma pasta de saída em Downloads não muda a raiz do MCP.
Na versão 0.2.1, rejeições esperadas retornam `status: rejected`, código, raiz e orientação
de recuperação. Isso é uma rejeição de entrada, mesmo quando a chamada MCP chegou ao servidor;
não significa análise concluída. Não repita o mesmo caminho nem tente mudar o nome da ferramenta.

Para gerar dumps IL2CPP, siga [Habilitar a geração de dump IL2CPP](#habilitar-a-geração-de-dump-il2cpp).
Depois de instalar e configurar o decodificador, você pode preencher **Variáveis de ambiente**
com esta linha, ajustando para o caminho real do executável:

```text
GET_OFFSETS_IL2CPP_DUMPER=C:\Tools\Il2CppDumper\Il2CppDumper.exe
```

Sem esse decodificador, as ferramentas de análise continuam disponíveis;
`run_il2cpp_dump` retorna `tool_not_configured`.
Outros clientes com formulário de servidor MCP local podem usar os mesmos campos de
comando, argumentos e pasta de trabalho, conforme o formato aceito pelo cliente.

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
| `discover_build` | Inventário limitado e pistas de motor, sem assumir o pareamento |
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
- Dumps brutos têm posições no arquivo; seus mapeamentos de processo não são reconstruídos.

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
