[README](../../README.md) · [Guide](GUIDE.md) · **Integrations** · [Documentation index](../README.md)

# Integrations

One page per tool: the exact commands to run it with Interpose, and the gotchas. It assumes the
broker is running (`interpose up`) and you have read the [60-second quickstart](../../README.md#try-it-in-60-seconds).

Two different things get "integrated", and it helps to keep them apart:

- **The agent** (Claude Code, Codex, Cursor...) is the program you launch with `interpose run`. It
  gets references instead of keys, and so does everything it starts.
- **The code the agent writes or runs** (an app using the OpenAI SDK, a `curl`, an MCP server) is
  where the references are spent. It sends them through the broker, which injects the real key.

Every recipe is marked with how it was checked:

- ✅ **checked**: run end to end against a scratch vault. The SDK recipes used fake keys, and the
  provider's own `401` reply showed that the broker had injected the vault's value.
- ⚠️ **expected**: follows from the documented behavior (base-URL variable, `HTTPS_PROXY`) but has
  not been run end to end yet. Reports are welcome.

| Tool | Kind | Status |
| --- | --- | --- |
| [Claude Code](#claude-code) | agent | ✅ Claude Code 2.1 |
| [Codex CLI](#codex-cli) | agent | ⚠️ expected |
| [Gemini CLI](#gemini-cli) | agent | ⚠️ expected |
| [VS Code, Cursor and other editors](#vs-code-cursor-and-other-editors) | agent host | ⚠️ expected |
| [OpenAI SDK](#openai-sdk-python-and-nodejs) (Python, Node.js) | app code | ✅ `openai` 3.68 (Python), Node 22 `fetch` |
| [Anthropic SDK](#anthropic-sdk) | app code | ✅ `anthropic` 2.20 |
| [LangChain](#langchain) | app code | ✅ `langchain-openai`, `langchain-anthropic` |
| [Plain HTTP](#plain-http-curl-httpx-requests-fetch) (`curl`, `httpx`, `requests`, `fetch`) | app code | ✅ |
| [`gh`, `git` and other CLIs](#gh-git-and-other-clis) | app code | ✅ `gh` 2.103 |
| [MCP servers](#mcp-servers) | app code | ⚠️ expected |

## Before you start

Store each key once (hidden prompt) and approve the ready-made policy for its provider. With the
[Windows service](GUIDE.md#protect-the-vault-install-the-service-windows), do both in the
dashboard instead.

```bash
interpose secret add openai/prod
interpose policy templates            # hosts and credential slot for ~30 providers
interpose import --apply              # or: move the keys already in your .env files
```

Then teach the agent the rules, once per machine. The text tells it to use `$INTERPOSE_PROXY`, to
read `[REDACTED]` and `403 PolicyViolation` correctly, and to ask you for a missing credential
instead of asking for the key:

```bash
interpose agents install --global     # Claude Code skill, ~/.codex/AGENTS.md, ~/.gemini/GEMINI.md
interpose agents install              # in a project: AGENTS.md, CLAUDE.md, GEMINI.md, Cursor rule
```

## Agents

### Claude Code

```yaml
# session.yaml
version: 1
environment:
  OPENAI_API_KEY: secret://openai/prod          # what the app you are building uses
public_environment:
  OPENAI_BASE_URL: ${INTERPOSE_PROXY}/api.openai.com/v1
```

```bash
interpose run --profile session.yaml -- claude
```

Claude Code keeps its own login (`claude.ai` subscription or Console). Inside the session it sees
`secret://openai/prod`, and its calls through the broker come back with `[REDACTED]` where the key
was echoed.

The skill can also come from the Claude Code plugin marketplace instead of
`interpose agents install --global`, and it then updates with the plugin:

```text
/plugin install interpose --marketplace MedusaCloud/interpose-agent
```

> **Gotcha: a policy for `api.anthropic.com` and `HTTPS_PROXY` together.** Claude Code's own model
> traffic goes to `api.anthropic.com` through the session's `HTTPS_PROXY`. Once some policy allows
> that host (because the app you are building calls Anthropic), the broker opens that traffic too.
> The first model request whose conversation contains a `secret://` reference (the agent read a
> `.env` file, ran `printenv`...) is then denied, and Claude Code stops with
> `Failed to authenticate. API Error: 403 PolicyViolation`. Until the broker handles this case,
> launch Claude Code without the transparent proxy:
>
> ```bash
> interpose run --no-https-proxy --profile session.yaml -- claude
> ```
>
> The base-URL variables and `$INTERPOSE_PROXY` keep working, which covers the SDKs. Only tools that
> need `HTTPS_PROXY` (`gh`, `git` and some MCP servers) lose their credentials.

> **Do not name a reference `ANTHROPIC_API_KEY` in the profile you launch Claude Code with**,
> unless you mean it. Claude Code reads that variable (and `ANTHROPIC_BASE_URL`) for its own login,
> so it would run on that API key, through the broker. For the app, use another name, such as
> `APP_ANTHROPIC_API_KEY`, and pass it to the SDK explicitly.

### Codex CLI

```bash
interpose run --profile session.yaml -- codex
```

With a ChatGPT login, Codex's own traffic goes to `chatgpt.com`. No policy covers that host, so
the broker tunnels it without reading it. The Claude Code gotcha above applies if you log Codex in
with an API key *and* some policy allows `api.openai.com`. In that case, use `--no-https-proxy`.
Codex's sandbox (`-s read-only`, `workspace-write`) may block network access for the commands it
runs, broker calls included. Allow network access in its configuration for sessions that need it.

### Gemini CLI

```bash
interpose run --profile session.yaml -- gemini
```

If a policy allows `generativelanguage.googleapis.com` and Gemini uses an API key, the same
gotcha as Claude Code applies.

### VS Code, Cursor and other editors

An extension runs inside the editor's process, so the editor itself has to be launched through
Interpose:

```bash
interpose run --profile session.yaml -- code .
interpose run --profile session.yaml -- cursor .
```

**Close every window of the editor first.** If one is already open, `code .` just signals the
running instance and exits, and the new window is served by the old process with the old
environment. Nothing is protected, and nothing warns you. See
[what Interpose can and cannot wrap](GUIDE.md#what-interpose-can-and-cannot-wrap).

## Code the agent writes or runs

### OpenAI SDK (Python and Node.js)

The SDKs read both variables from the environment, so the profile above is all they need:

```python
from openai import OpenAI
client = OpenAI()                     # OPENAI_API_KEY=secret://..., OPENAI_BASE_URL=broker
```

```javascript
import OpenAI from "openai";
const client = new OpenAI();          // same variables
```

To pass them explicitly:
`OpenAI(api_key=os.environ["OPENAI_API_KEY"], base_url=os.environ["INTERPOSE_PROXY"] + "/api.openai.com/v1")`.

### Anthropic SDK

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

The Python SDK 2.x sends the key as `Authorization: Bearer`, and older clients send it as
`x-api-key`. The `anthropic` template allows both. A policy made from the template in 0.2.0 or
earlier allows only `x-api-key`, so the SDK gets `403 PolicyViolation: reference is not allowed in
header 'authorization'`. Add `- header: Authorization` to its `inject` list.

In a project where you do not launch Claude Code with that profile, the standard
`ANTHROPIC_API_KEY` and `ANTHROPIC_BASE_URL` names work too, and `anthropic.Anthropic()` needs no
arguments.

### LangChain

`ChatOpenAI` and `ChatAnthropic` use the official SDKs underneath, so the variables above apply:

```python
from langchain_openai import ChatOpenAI
llm = ChatOpenAI(model="gpt-5-mini")                    # OPENAI_* from the environment

from langchain_anthropic import ChatAnthropic
llm = ChatAnthropic(model="claude-haiku-5-5",
                    api_key=os.environ["APP_ANTHROPIC_API_KEY"],
                    base_url=os.environ["APP_ANTHROPIC_BASE_URL"])
```

### Plain HTTP (`curl`, `httpx`, `requests`, `fetch`)

Talk plain HTTP to the broker, with the reference where the key goes:

```bash
curl -s "$INTERPOSE_PROXY/api.github.com/user" -H "Authorization: Bearer $GITHUB_TOKEN"
```

```python
httpx.get(f"{os.environ['INTERPOSE_PROXY']}/api.github.com/user",
          headers={"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}"})
```

With the transparent proxy on (the default), plain `https://api.github.com/...` URLs work too.

### `gh`, `git` and other CLIs

Tools without a base-URL setting use the session's `HTTPS_PROXY`:

```yaml
environment:
  GH_TOKEN: secret://github/token
```

```bash
interpose run --profile session.yaml -- gh api user
```

`interpose run` points the session at the broker's CA, through `SSL_CERT_FILE`,
`REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS` and Git's own setting. Node honors `HTTPS_PROXY` in
`fetch` only from 22.21 / 24.5, so with an older Node use the base-URL form. See
[`HTTPS_PROXY`](GUIDE.md#tools-without-a-base-url-setting-https_proxy).

### MCP servers

A stdio MCP server started by the agent inherits the session's environment. Put references in its
`env`, never values:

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

This works when the server honors `HTTPS_PROXY` and the CA variables (Go and Python servers, Node
from 22.21 / 24.5) and the policy allows its host. Servers that run in Docker do not inherit the
session's environment. `interpose scan` flags plaintext keys in `.mcp.json`,
`claude_desktop_config.json` and similar files, and `interpose import` replaces them with references.

## Something missing?

Open an [issue](https://github.com/MedusaCloud/interpose-agent/issues) with the tool, the version, and
what `interpose env validate` and the dashboard's activity view show. A recipe moves from ⚠️ to ✅
once someone has run it end to end.
