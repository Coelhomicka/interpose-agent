[README](../../README.md) · **Guide** · [Integrations](INTEGRATIONS.md) · [Documentation index](../README.md)

# Interpose guide

Everything past the [60-second quickstart](../../README.md#try-it-in-60-seconds): the dashboard and the
CLI in depth, bringing an existing project, which tools can be wrapped, the Windows service, and the
transports. The [architecture](ARCHITECTURE.md) and the [threat model](THREAT_MODEL.md) explain why
it works the way it does.

## Contents

- [Where each piece runs](#where-each-piece-runs)
- [Protect the vault: install the service (Windows)](#protect-the-vault-install-the-service-windows)
- [Bring an existing project: scan, import, doctor](#bring-an-existing-project-scan-import-doctor)
- [Quickstart: the dashboard](#quickstart-the-dashboard)
  - [Project and global scopes](#project-and-global-scopes)
- [Quickstart: the CLI](#quickstart-the-cli)
- [What Interpose can and cannot wrap](#what-interpose-can-and-cannot-wrap)
  - [Tools without a base-URL setting: `HTTPS_PROXY`](#tools-without-a-base-url-setting-https_proxy)
- [Verifying without resolving](#verifying-without-resolving)
- [Telling the agent the rules](#telling-the-agent-the-rules)
- [Transport support](#transport-support)
- [Audit attribution is self-reported](#audit-attribution-is-self-reported)
- [Limited executor](#limited-executor)
- [Administrative API](#administrative-api)

## Where each piece runs

```mermaid
flowchart LR
    subgraph USER["Your account (untrusted)"]
        AG["Agent + generated code<br/>holds secret:// refs"]
        CLI["interpose CLI<br/>setup · up · run"]
        BRW["Browser<br/>dashboard"]
    end
    subgraph SVC["Interpose service: NT SERVICE\Interpose"]
        PX["Broker :9876"]
        DSH["Dashboard :18888"]
    end
    VAULT[("Vault + master key<br/>ProgramData\Interpose\vault")]
    UP["Upstream APIs"]

    CLI -->|"launches with refs only"| AG
    AG -->|"secret:// in an allowed slot"| PX
    PX -->|"policy, then decrypt"| VAULT
    PX -->|"real key"| UP
    BRW -->|"write-only values, policies"| DSH
    DSH --> VAULT
    AG -.->|"✗ access denied by the OS"| VAULT
```

On Windows, `interpose setup` installs the broker and dashboard as a service under its own OS
identity, so the vault is out of reach of anything running as you — including the agent. Without it
(development mode, and on Linux and macOS today) the same components run as you from
`interpose up`. [`docs/en/ARCHITECTURE.md`](ARCHITECTURE.md) has the full picture, the install and
login flows, and the request lifecycle.

## Protect the vault: install the service (Windows)

Out of the box the broker runs as you, so any program running as you, an agent included, can read
the vault and its key from disk. Install the service once to close that:

```powershell
interpose setup        # one administrator (UAC) prompt; never again after this
```

`setup` copies a private Python runtime and Interpose into `%ProgramFiles%\Interpose`, registers
the `Interpose` service under the virtual account `NT SERVICE\Interpose` (no password, no login),
and moves your vault into `%ProgramData%\Interpose\vault`, which only that account, SYSTEM, and
elevated administrators can open. The copy in your profile is destroyed.

The service does **not** start with Windows. Like `aspire run`, `interpose up` starts it, opens the
dashboard and keeps running in the terminal; **Ctrl+C stops it**. `setup` lets your account start
and stop this one service, so none of that needs administrator rights. While it runs,
`interpose run` points sessions at it. Nothing else changes for the agent.

Run `setup` yourself, not from an agent session: until the service exists, the code it installs
from is still writable by that agent. Never run an agent elevated; an administrator can read
anything. `interpose service status|start|stop|uninstall` manage the service; `uninstall` keeps the
vault unless you pass `--purge`.

In `session.yaml`, write broker URLs as `${INTERPOSE_PROXY}/<host>`. It expands to the broker
address for the current project, with or without the service.

## Bring an existing project: scan, import, doctor

```powershell
interpose doctor            # is the vault protected? Windows Hello? agents? plaintext keys here?
interpose scan              # list plaintext credentials (values never printed); exit 1 if any
interpose import            # show what would move
interpose import --apply    # move them into the vault and replace each one with its secret:// reference
```

`scan` and `import` read the credential files of every common stack, not only `.env`:

| Stack | Files |
|---|---|
| dotenv (Node, Python, Ruby, PHP, Go, Docker) | `.env`, `.env.*`, `*.env`, `.flaskenv`, `.envrc` (direnv) |
| .NET / Azure Functions | `appsettings*.json`, `secrets.json`, `local.settings.json`, `web.config`, `app.config` |
| Java / Spring / Android | `application*.properties`, `application*.yml`, `gradle.properties`, `local.properties` |
| Rails | `config/secrets.yml`, `config/database.yml`, `config/application.yml` |
| Python / Django | `settings.py`, `local_settings.py`, `config.py` |
| PHP / WordPress | `wp-config.php`, `config.php` |
| Docker / Kubernetes / Helm | `docker-compose*.yml`, `compose*.yml`, `values*.yaml`, `secrets.yaml` |
| Terraform | `*.tfvars`, `*.auto.tfvars` |
| Cloudflare / Streamlit / Rust | `.dev.vars`, `wrangler.toml`, `.streamlit/secrets.toml`, `.cargo/credentials.toml` |
| Package managers | `.npmrc`, `.pypirc`, `pip.conf`, `.netrc`, `.yarnrc.yml` |
| MCP and agent configs | `.mcp.json`, `mcp.json`, `claude_desktop_config.json`, `settings.local.json` |
| Source code | keys with an unmistakable shape (`ghp_…`, `sk-ant-…`, `AKIA…`, private key blocks); reported, never rewritten |

Values from about 30 known API providers (OpenAI, Anthropic, GitHub, Stripe, Slack, Hugging Face,
Gemini, Supabase...) move into the vault with a ready-made policy (`interpose policy templates`).
With the service, the policy is suggested in the dashboard, where you review the hosts and approve
it. Values the broker cannot inject yet (database passwords, AWS keys, private keys) are reported
and left in place unless you pass `--include-unbrokered`. Values committed to git are flagged: they
stay in the history, so rotate them.

Block new plaintext keys at commit time with [pre-commit](https://pre-commit.com):

```yaml
- repo: https://github.com/MedusaCloud/interpose-agent
  rev: <tag or commit>
  hooks:
    - id: interpose-scan
```

## Quickstart: the dashboard

From your project folder:

```bash
interpose up
```

```text
  Interpose
  Project:    my-app (C:\code\my-app)
  Proxy:      http://127.0.0.1:9876
  Dashboard:  http://127.0.0.1:18888/login?t=…
              (single-use login link; restart for a new one)
```

This starts the broker and a local dashboard in one process and opens the dashboard in your
browser, in the style of the .NET Aspire dashboard. With the [service](#protect-the-vault-install-the-service-windows)
installed, `interpose up` starts the service instead, checks that it owns both ports, asks it for a
single-use login link bound to the current folder, and opens it; Ctrl+C stops the service again.
From there you can:

- **register the folder as a project** — its secrets and policies apply only when the runtime runs
  there;
- **add secrets** to the project or to the global scope. Values are write-only: they are encrypted
  on submit and no screen or endpoint ever returns them;
- **write policies** with a form — hosts, methods, paths, and where the credential may appear —
  with a live YAML preview;
- **watch activity** live: every allowed and denied request, with the reason and the location of the
  reference;
- **copy a `.env` and `session.yaml`** for the agent, built from what is configured.

### Project and global scopes

The same reference can mean different values in different places. Inside a registered project,
`secret://openai/prod` resolves to the project's value if there is one, and to the global value
otherwise. Policies follow the same chain, so a project policy can narrow — or widen — how a shared
global secret may be used in that project only.

A project covers its folder and everything below it; when projects are nested, the closest one wins.
Opening the dashboard in a folder inside a project offers to register that folder as its own
project, and clicking the project name in the top bar unregisters it (deleting its project secrets
and policies). Home folders and drive roots cannot be registered, since they would cover almost
everything.

Which project is active comes from the registry the operator manages in the dashboard, never from a
file in the repository. An agent that edits the workspace cannot point its session at another
project's secrets. Project ciphertexts are also bound to their scope through AES-GCM associated
data, so moving a row between scopes in the database makes it fail to decrypt instead of resolving
in the wrong place.

The dashboard login link works once and becomes an `HttpOnly`, `SameSite=Strict` session cookie.
The dashboard rejects non-loopback `Host` headers and cross-origin requests, requires a per-session
CSRF token for every change, and serves a strict Content Security Policy.

## Quickstart: the CLI

**1. Store a secret** through a hidden prompt — the value is never echoed or passed as an argument:

```bash
interpose secret add openai/prod
interpose secret list
```

**2. Grant a capability.** Policies come from an operator-controlled file. A session profile can
never grant one, so an agent cannot authorize itself by editing a project file:

```yaml
# openai-policy.yaml
secret: openai/prod

allow:
  hosts:
    - api.openai.com

methods:
  - GET
  - POST

# Optional: restrict which upstream paths may use the credential.
paths:
  - /v1/*

# Optional: where in the request the reference may appear. When omitted, only the
# Authorization and X-API-Key headers are accepted.
inject:
  - header: Authorization
```

**Where a reference may appear is part of the policy.** The broker records where each reference sits
in a request — which header, which query or form field, or the body — and denies any occurrence
outside the policy's `inject` slots *before* resolving it. Without this, an allowed host becomes an
exfiltration channel: a reference placed in the body of a `POST api.github.com/gists` would be
published by the very API it authenticates, and one placed in a chat message could be echoed back
in a transformed form that exact-match redaction cannot catch. Use `query: key` or `form: token`
entries for APIs that take the credential there.

```bash
interpose policy add openai-policy.yaml
interpose policy list
```

**3. Declare the session.** The profile binds conventional variable names to references:

```yaml
# session.yaml
version: 1

environment:
  OPENAI_API_KEY: secret://openai/prod

public_environment:
  OPENAI_BASE_URL: ${INTERPOSE_PROXY}/api.openai.com/v1
```

`${INTERPOSE_PROXY}` expands to the broker's address for the current folder's project, for example
`http://127.0.0.1:9876/p/my-app/proxy`, so the same profile works in development and against the
service. A literal `http://127.0.0.1:9876/proxy/...` URL also works; it uses the broker's own scope.

**4. Start the broker** in a trusted terminal — skip this with the service installed:

```bash
interpose proxy --host 127.0.0.1 --port 9876
```

**5. Run the agent** with a sanitized environment:

```bash
interpose run --profile session.yaml -- claude
```

The child process receives `OPENAI_API_KEY=secret://openai/prod`, plus `INTERPOSE_PROXY` with the
broker address for the current project. Credentials inherited from your own shell are stripped — the
environment is rebuilt from an allowlist — and the launcher never passes `INTERPOSE_MASTER_KEY` or
`INTERPOSE_HOME` to the child. Run it from a normal terminal: it refuses an administrator one.

The launcher does not care what it is starting — it passes the command through unchanged:

```bash
interpose run --profile session.yaml -- codex
interpose run --profile session.yaml -- cursor
interpose run --profile session.yaml -- gemini
interpose run --profile session.yaml -- python my_script.py
```

There is an optional `--agent NAME` flag. It is a label for audit records and nothing else: no
policy is keyed to it, and no behavior changes with it. See
[audit attribution](#audit-attribution-is-self-reported) before relying on it.

## What Interpose can and cannot wrap

Which tool you run matters, but not because Interpose knows their names. A tool works with the
broker when it meets two conditions:

**1. It inherits the environment Interpose builds.** The launcher governs the process it starts and
that process's children. Anything already running is untouched.

This is why CLI agents fit naturally and IDE extensions usually do not. An extension runs inside the
editor's process, so the editor itself has to be launched through Interpose:

```bash
interpose run --profile session.yaml -- code .
```

> **Watch out:** if a window of the editor is already open, `code .` typically just signals the
> running instance and exits. The new window is served by the old process, with the old
> environment — so nothing is protected, and nothing warns you. Close every window first, or use a
> separate profile directory for the managed session.

**2. Its requests reach the broker.** Either way works:

- **A base-URL setting** (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, a custom-endpoint field). The
  tool talks plain HTTP to `$INTERPOSE_PROXY/<host>/...` and the broker opens the HTTPS connection.
  This is the simplest path and needs no certificate.
- **`HTTPS_PROXY`**, which `gh`, `git`, `curl`, `npm`, Python, Go and most MCP servers honor.
  `interpose run` sets it; see [Tools without a base-URL setting](#tools-without-a-base-url-setting-https_proxy).

A tool that stores its key in the editor's own secret storage and calls the vendor endpoint itself,
ignoring both, cannot be wrapped: there is nowhere to put a reference.

If a tool has a custom-endpoint setting in its UI, point that setting at the broker and put the
`secret://` reference in its key field. That works even when the tool is not launched by Interpose,
as long as the broker is running.

Verify a session with `interpose env validate` and by watching the audit log: if requests are not
appearing there, the tool is reaching the network on its own.

### Tools without a base-URL setting: `HTTPS_PROXY`

`interpose run` points the agent's process tree at a second broker port (`9877`) through
`HTTPS_PROXY`, so a command like this works unchanged:

```bash
GH_TOKEN=secret://github/token gh api /user        # the agent never has the token
curl -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user
```

- **Hosts that some policy allows** are opened by the broker: it answers the TLS with a
  certificate from its own local CA, reads the request, and runs exactly the same checks as the
  explicit transport (host, method, path, injection slot, then substitution, redaction and audit).
  Requests inside the tunnel must name the tunnel's host.
- **Every other host** gets a plain tunnel the broker does not read. No credential can be injected
  there, so the agent sends what it already had: references at most. The broker is not an egress
  firewall; OS-level egress control is still the way to stop direct connections.
- **The CA is trusted only by the agent's session.** The key stays in the vault folder (closed to
  your processes with the service). Nothing is added to the Windows certificate store; `run` sets
  `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, Git's CA and
  backend, and a session `curlrc` (Schannel builds of curl read only that). Browsers and other
  programs never trust it.
- The project is the proxy user name (`http://my-app:interpose@127.0.0.1:9877`).

Checked with Python (`httpx`, `requests`), `git`, `gh`, Windows' `curl.exe` and Git's `curl`.
Node honors `HTTPS_PROXY` in `fetch` from 22.21 / 24.5 (`NODE_USE_ENV_PROXY`, which `run` sets);
older Node versions go direct and fail without a credential, as before. Tools that pin
certificates or ignore proxy variables are not covered. Responses are buffered, not streamed, and
the upstream timeout is 30 seconds. `interpose run --no-https-proxy` turns the mode off.

## Verifying without resolving

Every validation path works on references alone. None of them decrypt anything:

```bash
interpose profile validate session.yaml
interpose profile env session.yaml
interpose env validate .env --profile session.yaml    # check what the agent wrote
```

`env validate` guards against the most common failure mode: an agent that "helpfully" replaces a
reference with a plaintext value, a `****` placeholder, or an invented token.

## Telling the agent the rules

Agents work better when they know how Interpose works: call `$INTERPOSE_PROXY/<host>/<path>` with
the reference in the `Authorization` header, read `[REDACTED]` and `403 PolicyViolation` correctly,
and ask you to add a missing credential in the dashboard instead of asking for the key.

```bash
interpose agents install            # in a project: AGENTS.md, CLAUDE.md, GEMINI.md, Cursor rule
interpose agents install --global   # user level: Claude Code skill, ~/.codex/AGENTS.md, ~/.gemini/GEMINI.md
interpose agents print              # the same text, to paste into a settings screen
```

`AGENTS.md` is read by Codex, Cursor, Devin, Antigravity, GitHub Copilot, Jules, Amp, Windsurf and
others; `CLAUDE.md` and the skill cover Claude Code; `GEMINI.md` covers Gemini CLI and Antigravity.
For tools configured only through a settings screen — Devin's knowledge, Cursor's user rules —
paste the output of `interpose agents print`. Shared files get a marked block that reinstalling
replaces and `interpose agents remove` deletes; the rest of the file is never touched.
`interpose setup` installs the user-level files for the agents it finds.

`interpose run` also sets `INTERPOSE_PROXY` in the agent's environment, already pointing at the
current project, so the instructions work unchanged in every project.

The instructions are advisory: an agent that ignores them gains nothing, because enforcement is the
broker's and the OS's. [`docs/en/AGENT_CREDENTIALS.md`](AGENT_CREDENTIALS.md) states the same
contract as a reference document.

## Transport support

| Transport | Status |
| --- | --- |
| Explicit local transport `http://127.0.0.1:9876/proxy/{host}/{path}` | Implemented — recommended |
| Per-project transport `http://127.0.0.1:9876/p/{project}/proxy/{host}/{path}` | Implemented — what `${INTERPOSE_PROXY}` produces |
| External TLS origination (broker opens its own HTTPS connection) | Implemented |
| Scheme-aware policy (insecure external HTTP denied by default) | Implemented |
| Query, form, JSON body, and header substitution | Implemented |
| `HTTPS_PROXY` on port `9877`: TLS opened by the broker for hosts a policy allows | Implemented — set by `interpose run` |
| `HTTPS_PROXY` to hosts no policy allows | Unread tunnel: no credential can apply there |
| `HTTP_PROXY` (absolute-form `http://`) | Implemented on port `9877` |
| HTTPS `CONNECT` on the broker port `9876` | **Rejected** with `501` |
| Certificate-pinned clients, streaming responses, WebSocket | Not implemented |
| Database auth, SSH, mTLS, SigV4 signing | Not implemented — needs protocol-level brokers |

The broker never tunnels a connection to a host where it could inject a credential: those it opens
and reads, or refuses. A tunnel it cannot read would be a place where policy silently stops
applying.

## Audit attribution is self-reported

The broker accepts requests on loopback with no client authentication, so it cannot verify *which*
process sent one. The `--agent` label you pass to `interpose run` reaches the child's environment
but not the broker, which means broker-side audit records currently carry the broker's own agent
name — in practice `unknown` — regardless of what you passed.

Audit records are reliable about *what happened*: the reference used, the destination, the policy
decision, and the upstream status. They are not reliable about *who did it* when more than one
managed session shares a broker. Verified per-agent attribution needs the authenticated daemon on
the [roadmap](ROADMAP.md); anything achievable before that is self-reported by an untrusted
process and therefore forgeable.

[`docs/en/THREAT_MODEL.md`](THREAT_MODEL.md) has the full per-threat breakdown. It is written to
be honest about what does not work, not to market what does.

## Limited executor

`interpose-exec` runs `curl` with the real secret:

```bash
interpose-exec --agent codex curl "https://api.github.com/user" \
  -H "Authorization: Bearer secret://github/prod"
```

The arguments that carry a reference are passed to `curl` on standard input as curl config
(`--config -`), so the resolved value never appears in the process list. `curl` itself still
**possesses** the plaintext while it runs. Prefer the broker, where the secret never enters a child
process at all.

Because of that, it is **off unless the policy opts in** with `allow_exec: true`. Even then:

- only `curl` runs with secret references; any other program is refused;
- a value containing a backslash or a control character is refused rather than sent altered, since
  curl's config syntax does not round-trip it reliably;
- schemeless `curl` targets such as `evil.example/path` count as destinations, so they cannot ride
  along next to an allowed `https://` URL;
- `curl` options that reroute traffic or read arguments from elsewhere (`-K/--config`, `--next`,
  `-x/--proxy`, `--resolve`, `--connect-to`, `-L/--location`, and similar) are refused;
- an explicit `--destination` is refused if the command also addresses another host.

Destination inference from argv is a heuristic. Treat `allow_exec` as accepting that risk.

## Administrative API

```bash
interpose api --host 127.0.0.1 --port 8000
```

`GET /health` · `GET|POST /secrets` · `DELETE /secrets/{id}` · `GET|POST /policies` · `GET /audit`

No endpoint returns a secret value. On start, the API prints a one-time admin token to the
operator's terminal; every route except `/health` requires `Authorization: Bearer <token>`. The
token is held only in memory and never written to disk, where an agent running as the same user
could read it. Without it, any local process could register a policy allowing its own host and
then spend the secret through the broker.

Both the API and the broker refuse to bind to a non-loopback address, reject requests whose `Host`
is not loopback (DNS rebinding), and reject requests carrying a browser `Origin` or a cross-site
`Sec-Fetch-Site` header, so a web page cannot drive them.
