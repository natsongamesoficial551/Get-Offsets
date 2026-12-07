# Get-Offsets MCP

Servidor MCP local para IAs analisarem binários e dumps com evidências reproduzíveis.
Python 3.11+, Windows/Linux/macOS, transporte **stdio**, SDK oficial MCP 2.x.

## O que funciona na versão 0.1

| Ferramenta | Resultado |
| --- | --- |
| `capabilities` | Adaptadores, limites e roteiro de análise |
| `inspect_binary` | PE: seções, RVA, base preferencial; ELF: segmentos PT_LOAD, VA de link |
| `scan_signature` | AOB com `??`, matches sobrepostos, limite e ambiguidade |
| `read_hex` | Bytes em uma posição do arquivo e mapeamento de endereço |
| `resolve_rel32` | Deslocamento relativo assinado de 32 bits, com endereço da próxima instrução informado |
| `query_offsets` | Importação/pesquisa paginada de `dump.cs` e snapshots JSON |
| `compare_offsets` | Campos/métodos adicionados, removidos e alterados entre builds |

Cada resultado de análise identifica o arquivo por SHA-256. Os prompts `analyze_artifact` e
`compare_builds`, e os recursos `offsets://workflow` e `offsets://snapshot-schema`, orientam a IA.
O cliente precisa suportar MCP stdio; suporte a prompts e recursos varia conforme o cliente.

**Não existe extração universal de todos os jogos nesta versão.** A base aceita binários PE/ELF
e arquivos brutos; interpretar estruturas exige um adaptador para o formato correspondente.
O adaptador IL2CPP importa um `dump.cs` já produzido no estilo Il2CppDumper. Não gera esse dump
a partir de `GameAssembly.dll`/`global-metadata.dat`. Unreal, Mono, Godot e motores próprios
podem fornecer snapshots JSON, mas seus formatos nativos ainda não têm adaptador.
Não há captura de memória de processos, conexão a jogos ou validação em execução.

## Instalação

```powershell
git clone https://github.com/natsongamesoficial551/Get-Offsets.git
cd Get-Offsets
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"
.venv/Scripts/get-offsets --root ./examples/artifacts
```

No Linux/macOS, use `.venv/bin/python` e `.venv/bin/get-offsets`.
O último comando aguarda mensagens MCP em stdin; a ausência de um menu é esperada.
Use uma pasta de artefatos dedicada e caminhos relativos a ela nas ferramentas.
Limites: 512 MiB por binário, 32 MiB por dump de texto, 1000 resultados por página.

## Conectar uma IA

Exemplo de configuração para clientes que usam `mcpServers`. Substitua os dois caminhos
absolutos pelas pastas da sua instalação e dos seus artefatos. Não é necessário token de API.

```json
{
  "mcpServers": {
    "get-offsets": {
      "command": "C:/caminho/Get-Offsets/.venv/Scripts/get-offsets.exe",
      "args": ["--root", "C:/caminho/artefatos"]
    }
  }
}
```

Alternativamente: `python -m get_offsets.server --root /caminho/artefatos`, usando o Python
do ambiente instalado. `GET_OFFSETS_ROOT` também configura a raiz.
O servidor só lê arquivos dentro dessa pasta, inclusive após resolver links simbólicos.
Nenhuma ferramenta executa comandos ou altera os binários.

## Caminho manual

1. Separe os artefatos de uma build e registre o hash e a versão.
2. Identifique o formato e o motor com ferramentas de análise de sua escolha.
3. Em um `dump.cs` compatível, encontre a classe e o campo ou assinatura completa do método.
   O comentário `// 0x18` de um campo é um deslocamento na estrutura; `RVA: 0x1020` é relativo
   à base do módulo. Esses valores não são endereços intercambiáveis.
4. Para padrões de bytes, confira todas as ocorrências e o contexto das instruções.
5. Compare com a build seguinte e confirme a semântica do símbolo antes de consumir o resultado.

## Caminho pelo MCP

Com `--root ./examples/artifacts`, peça à IA:

> Leia offsets://workflow, consulte capabilities e use query_offsets para buscar Player em
> dump.cs. Compare dump.cs com build-v2.json e apresente valores antigos e novos, tipos de
> endereço e hashes. Não afirme validação em execução.

Chamadas equivalentes:

```json
{"tool": "query_offsets", "arguments": {"path": "dump.cs", "search": "health"}}
{"tool": "compare_offsets", "arguments": {"old_path": "dump.cs", "new_path": "build-v2.json"}}
{"tool": "scan_signature", "arguments": {"path": "module.bin", "pattern": "48 8B ?? 90"}}
```

`module.bin` é um nome ilustrativo: forneça seu próprio arquivo. As fixtures incluídas são
sintéticas e contêm quatro registros de `Demo.Player`, não offsets reais de um jogo.
Use `next_start` para continuar a paginação até retornar `null`.

## Adaptadores e formato de intercâmbio

```json
{
  "schema_version": 1,
  "entries": [
    {"owner": "Demo.Player", "name": "health", "kind": "field_offset", "value": 24}
  ]
}
```

`kind`: `field_offset`, `rva`, `file_offset` ou `va`; `value`: inteiro JSON sem sinal de 64 bits.
A identidade é `(owner, name, kind)`. Use a assinatura completa nos métodos para preservar
sobrecargas. Duplicatas ambíguas são rejeitadas, em vez de sobrescrever registros.
O hash reportado é do artefato lido, não necessariamente do executável original da build.
Armazene snapshots de cada build junto ao binário e sua identificação.

Para um novo adaptador, implemente a transformação no módulo `dumps.py`, registre sua seleção
em `load`, exponha-o em `capabilities` e adicione fixtures e testes de casos ambíguos.
Nenhum adaptador é carregado dinamicamente a partir dos artefatos.

## Precisão e limites

- `preferred_va` de PE usa a base do arquivo; ASLR pode mudar a base real.
- `link_va` de ELF exige o load bias real para chegar ao endereço em execução.
- Assinaturas em dumps brutos retornam posições no arquivo, sem reconstruir mapeamentos.
- Um match único não prova a identidade de uma função. RVAs zero podem estar sem resolução.
- O parser `dump.cs` cobre campos com comentários hexadecimais e métodos com RVA e assinatura
  na próxima linha não vazia/comentário. Outros dialetos precisam de adaptadores.
- Mudanças de assinatura aparecem como remoção e adição. Não há correspondência semântica.
- Arquivos devem permanecer estáveis durante a análise; não substitua artefatos entre chamadas.
- Texto de artefatos é dado não confiável; as instruções do MCP orientam a IA a não executá-lo.

## Desenvolvimento

```powershell
python -m pip install -e ".[dev]"
python -m ruff check .
python -m pytest -q
```

Os testes usam fixtures sintéticas, exercitam o protocolo MCP e um subprocesso stdio.
A CI repete a suíte em Windows/Linux com Python 3.11/3.13.

Próximas etapas: metadados explícitos de build nos snapshots, importadores de exportações
de ferramentas de análise, adaptadores de motor com fixtures reais autorizadas, e validação
de candidatos por referências cruzadas. Captura de dumps é uma etapa futura separada.

Referência do protocolo e SDK: [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk).
