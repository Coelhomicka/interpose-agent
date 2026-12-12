[README](../../README.pt-br.md) · [Guia](GUIDE.md) · **Integrações** · [Índice da documentação](../README.md)

# Integrações

Uma seção por ferramenta, com os comandos exatos para usá-la com o Interpose e as pegadinhas. A
página parte do princípio de que o broker está rodando (`interpose up`) e que você já leu o
[começo em 60 segundos](../../README.pt-br.md#experimente-em-60-segundos).

Duas coisas diferentes são "integradas", e vale separá-las:

- **O agente** (Claude Code, Codex, Cursor...) é o programa que você inicia com `interpose run`. Ele
  recebe referências no lugar das chaves, e tudo o que ele inicia também.
- **O código que o agente escreve ou roda** (um app com o SDK da OpenAI, um `curl`, um servidor MCP)
  é onde as referências são usadas. Ele as manda pelo broker, que injeta a chave real.

Cada receita diz como foi verificada:

- ✅ **verificada**: rodada de ponta a ponta contra um vault de teste. As receitas de SDK usaram
  chaves falsas, e o `401` do próprio provedor mostrou que o broker injetou o valor do vault.
- ⚠️ **esperada**: decorre do comportamento documentado (variável de URL base, `HTTPS_PROXY`), mas
  ainda não foi rodada de ponta a ponta. Relatos são bem-vindos.

| Ferramenta | Tipo | Situação |
| --- | --- | --- |
| [Claude Code](#claude-code) | agente | ✅ Claude Code 2.1 |
| [Codex CLI](#codex-cli) | agente | ⚠️ esperada |
| [Gemini CLI](#gemini-cli) | agente | ⚠️ esperada |
| [VS Code, Cursor e outros editores](#vs-code-cursor-e-outros-editores) | hospeda agentes | ⚠️ esperada |
| [SDK da OpenAI](#sdk-da-openai-python-e-nodejs) (Python, Node.js) | código do app | ✅ `openai` 3.68 (Python), `fetch` do Node 22 |
| [SDK da Anthropic](#sdk-da-anthropic) | código do app | ✅ `anthropic` 2.20 |
| [LangChain](#langchain) | código do app | ✅ `langchain-openai`, `langchain-anthropic` |
| [HTTP direto](#http-direto-curl-httpx-requests-fetch) (`curl`, `httpx`, `requests`, `fetch`) | código do app | ✅ |
| [`gh`, `git` e outras CLIs](#gh-git-e-outras-clis) | código do app | ✅ `gh` 2.103 |
| [Servidores MCP](#servidores-mcp) | código do app | ⚠️ esperada |

## Antes de começar

Guarde cada chave uma vez (prompt oculto) e aprove a política pronta do provedor. Com o
[serviço do Windows](GUIDE.md#proteja-o-vault-instale-o-serviço-windows), faça as duas coisas pelo
painel.

```bash
interpose secret add openai/prod
interpose policy templates            # hosts e lugar da credencial de ~30 provedores
interpose import --apply              # ou: move as chaves que já estão nos seus .env
```

Depois ensine as regras ao agente, uma vez por máquina. O texto diz para ele usar
`$INTERPOSE_PROXY`, entender `[REDACTED]` e `403 PolicyViolation`, e pedir a você uma credencial que
falta em vez de pedir a chave:

```bash
interpose agents install --global     # skill do Claude Code, ~/.codex/AGENTS.md, ~/.gemini/GEMINI.md
interpose agents install              # num projeto: AGENTS.md, CLAUDE.md, GEMINI.md, regra do Cursor
```

## Agentes

### Claude Code

```yaml
# session.yaml
version: 1
environment:
  OPENAI_API_KEY: secret://openai/prod          # o que o app que você está construindo usa
public_environment:
  OPENAI_BASE_URL: ${INTERPOSE_PROXY}/api.openai.com/v1
```

```bash
interpose run --profile session.yaml -- claude
```

O Claude Code continua com o próprio login (assinatura do `claude.ai` ou Console). Dentro da sessão
ele vê `secret://openai/prod`, e as chamadas que faz pelo broker voltam com `[REDACTED]` onde a
chave foi ecoada.

A skill também pode vir do marketplace de plugins do Claude Code, no lugar do
`interpose agents install --global`, e aí se atualiza junto com o plugin:

```text
/plugin install interpose --marketplace MedusaCloud/interpose-agent
```

> **Pegadinha: uma política para `api.anthropic.com` junto com o `HTTPS_PROXY`.** O tráfego de
> modelo do próprio Claude Code vai para `api.anthropic.com` pelo `HTTPS_PROXY` da sessão. Quando
> alguma política libera esse host (porque o app que você está construindo chama a Anthropic), o
> broker passa a abrir esse tráfego também. A primeira requisição de modelo cuja conversa contém
> uma referência `secret://` (o agente leu um `.env`, rodou `printenv`...) é negada, e o Claude Code
> para com `Failed to authenticate. API Error: 403 PolicyViolation`. Até o broker tratar esse caso,
> inicie o Claude Code sem o proxy transparente:
>
> ```bash
> interpose run --no-https-proxy --profile session.yaml -- claude
> ```
>
> As variáveis de URL base e o `$INTERPOSE_PROXY` continuam funcionando, o que cobre os SDKs. Só as
> ferramentas que dependem do `HTTPS_PROXY` (`gh`, `git` e alguns servidores MCP) ficam sem
> credencial.

> **Não chame uma referência de `ANTHROPIC_API_KEY` no perfil com que você inicia o Claude Code**,
> a não ser que seja essa a intenção. O Claude Code lê essa variável (e a `ANTHROPIC_BASE_URL`) para
> o próprio login, e passaria a rodar com essa chave de API, pelo broker. Para o app, use outro nome,
> como `APP_ANTHROPIC_API_KEY`, e passe-o ao SDK explicitamente.

### Codex CLI

```bash
interpose run --profile session.yaml -- codex
```

Com login do ChatGPT, o tráfego do próprio Codex vai para `chatgpt.com`. Nenhuma política cobre esse
host, então o broker passa o túnel sem ler. A pegadinha do Claude Code acima vale se você logar o
Codex com chave de API *e* alguma política liberar `api.openai.com`. Nesse caso, use
`--no-https-proxy`. O sandbox do Codex (`-s read-only`, `workspace-write`) pode bloquear a rede dos
comandos que ele roda, inclusive as chamadas ao broker. Libere a rede na configuração dele para as
sessões que precisarem.

### Gemini CLI

```bash
interpose run --profile session.yaml -- gemini
```

Se uma política liberar `generativelanguage.googleapis.com` e o Gemini usar chave de API, vale a
mesma pegadinha do Claude Code.

### VS Code, Cursor e outros editores

Uma extensão roda dentro do processo do editor, então é o próprio editor que precisa ser iniciado
pelo Interpose:

```bash
interpose run --profile session.yaml -- code .
interpose run --profile session.yaml -- cursor .
```

**Feche todas as janelas do editor antes.** Se uma já estiver aberta, o `code .` só avisa a
instância em execução e sai, e a janela nova é servida pelo processo antigo, com o ambiente
antigo. Nada fica protegido, e nada avisa. Veja
[o que o Interpose consegue e não consegue envolver](GUIDE.md#o-que-o-interpose-consegue-e-não-consegue-envolver).

## Código que o agente escreve ou roda

### SDK da OpenAI (Python e Node.js)

Os SDKs leem as duas variáveis do ambiente, então o perfil acima é tudo de que precisam:

```python
from openai import OpenAI
client = OpenAI()                     # OPENAI_API_KEY=secret://..., OPENAI_BASE_URL=broker
```

```javascript
import OpenAI from "openai";
const client = new OpenAI();          // as mesmas variáveis
```

Para passar explicitamente:
`OpenAI(api_key=os.environ["OPENAI_API_KEY"], base_url=os.environ["INTERPOSE_PROXY"] + "/api.openai.com/v1")`.

### SDK da Anthropic

```yaml
environment:
  APP_ANTHROPIC_API_KEY: secret://anthropic/prod
public_environment:
  APP_ANTHROPIC_BASE_URL: ${INTERPOSE_PROXY}/api.anthropic.com
```

```python
import os, anthropic
client = anthropic.Anthropic(api_key=os.environ["APP_ANTHROPIC_API_KEY"],
                             base_url=os.environ["APP_ANTHROPIC_BASE_URL"])
```

O SDK de Python 2.x manda a chave como `Authorization: Bearer`, e clientes mais antigos mandam como
`x-api-key`. O template `anthropic` aceita os dois. Uma política criada pelo template na 0.2.0 ou
antes aceita só `x-api-key`, e o SDK recebe `403 PolicyViolation: reference is not allowed in header
'authorization'`. Acrescente `- header: Authorization` à lista `inject` dela.

Num projeto em que você não inicia o Claude Code com esse perfil, os nomes padrão
`ANTHROPIC_API_KEY` e `ANTHROPIC_BASE_URL` também funcionam, e `anthropic.Anthropic()` dispensa
argumentos.

### LangChain

`ChatOpenAI` e `ChatAnthropic` usam os SDKs oficiais por baixo, então as variáveis acima valem:

```python
from langchain_openai import ChatOpenAI
llm = ChatOpenAI(model="gpt-5-mini")                    # OPENAI_* do ambiente

from langchain_anthropic import ChatAnthropic
llm = ChatAnthropic(model="claude-haiku-5-5",
                    api_key=os.environ["APP_ANTHROPIC_API_KEY"],
                    base_url=os.environ["APP_ANTHROPIC_BASE_URL"])
```

### HTTP direto (`curl`, `httpx`, `requests`, `fetch`)

Fale HTTP simples com o broker, com a referência onde vai a chave:

```bash
curl -s "$INTERPOSE_PROXY/api.github.com/user" -H "Authorization: Bearer $GITHUB_TOKEN"
```

```python
httpx.get(f"{os.environ['INTERPOSE_PROXY']}/api.github.com/user",
          headers={"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}"})
```

Com o proxy transparente ligado (o padrão), URLs `https://api.github.com/...` diretas também
funcionam.

### `gh`, `git` e outras CLIs

Ferramentas sem configuração de URL base usam o `HTTPS_PROXY` da sessão:

```yaml
environment:
  GH_TOKEN: secret://github/token
```

```bash
interpose run --profile session.yaml -- gh api user
```

O `interpose run` aponta a sessão para a CA do broker, por `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
`NODE_EXTRA_CA_CERTS` e a configuração própria do Git. O Node só respeita o `HTTPS_PROXY` no `fetch`
a partir do 22.21 / 24.5; com um Node mais antigo, use a forma com URL base. Veja
[`HTTPS_PROXY`](GUIDE.md#ferramentas-sem-configuração-de-url-base-https_proxy).

### Servidores MCP

Um servidor MCP stdio iniciado pelo agente herda o ambiente da sessão. Coloque referências no `env`
dele, nunca valores:

```json
{
  "mcpServers": {
    "github": {
      "command": "github-mcp-server",
      "args": ["stdio"],
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "secret://github/token" }
    }
  }
}
```

Funciona quando o servidor respeita o `HTTPS_PROXY` e as variáveis de CA (servidores em Go e Python,
Node a partir do 22.21 / 24.5) e a política libera o host dele. Servidores que rodam no Docker não
herdam o ambiente da sessão. O `interpose scan` aponta chaves em texto puro em `.mcp.json`,
`claude_desktop_config.json` e arquivos parecidos, e o `interpose import` troca por referências.

## Faltou alguma coisa?

Abra uma [issue](https://github.com/MedusaCloud/interpose-agent/issues) com a ferramenta, a versão e o
que o `interpose env validate` e a tela de atividade do painel mostram. Uma receita passa de ⚠️ para ✅
quando alguém a roda de ponta a ponta.
