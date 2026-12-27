# sandboxkit

Experimental harness for running autonomous AI agent tool calls inside a
policy-controlled workspace.

Agents propose actions. **sandboxkit** executes them. Every shell command,
file operation, and HTTP request is checked against a policy, written to a
JSONL audit log, and (when Docker is available) run in a constrained
container.

This project is **experimental**. It is useful for local research, demos, and
evaluation. It is not a production security boundary. Read the threat model
before you trust it with anything important.

## What it does

- Runs agent tool calls: `shell`, `read_file`, `write_file`, `list_dir`, `http_get`
- Loads a YAML policy: command allow/deny lists, path deny globs, network on/off, domain allow list, timeouts, output caps
- Jails file paths to a workspace directory
- Defaults network to **off**
- Records every action to JSONL
- Ships two agents:
  - `scripted` — fully offline replay of a YAML script (used by tests and the quickstart)
  - `openai` — talks to an OpenAI-compatible Chat Completions API when `OPENAI_API_KEY` is set
- Offers two backends:
  - `local` — process runner with policy checks, path jail, timeouts, and a reduced environment
  - `docker` — container with no network by default, memory/CPU/PID limits, dropped capabilities, read-only root filesystem, and a bind-mounted workspace

## Threat model and limits

**Intended use.** You are evaluating an experimental agent on a machine you
control. The agent may be buggy, confused, or prompt-injected. You want
accidental `rm -rf`, path traversal, surprise network calls, and unbounded
output to be blocked and logged.

**What the policy engine can do**

- Refuse commands that are not allow-listed, or that are deny-listed
- Keep file tools inside the workspace, including after symlink resolution
- Refuse HTTP unless you enable network and name the domains
- Stop a command that exceeds the timeout
- Truncate oversized output
- Keep API keys out of the local backend environment

**What this is not**

- The `local` backend is **not** isolation. Commands run as your user on the
  host. A determined process can still try to attack the machine; the harness
  only mediates the tools it is asked to run.
- The `docker` backend is stronger, and still depends on your kernel, Docker
  daemon, and image. Container escapes are out of scope.
- HTTP on the `local` backend, when you enable it, is performed by the host
  Python process after the domain check. Prefer Docker if you care about
  network isolation.
- Allow-listing `python3` is powerful: a Python process can do a great deal
  inside the workspace. Treat language runtimes as privileged tools.
- Audit logs may contain file contents and command output. Protect them.
- This is not a multi-tenant sandbox, a malware lab, or a guarantee of safety.

If you need a hard isolation boundary, use a dedicated VM or a reviewed
container platform, and treat sandboxkit as the policy and audit layer on top.

## Install

Python 3.10+ is required.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Quickstart (offline)

No API key and no network are required. Docker is optional; this command
forces the local backend so it works everywhere:

```bash
sandboxkit run \
  --backend local \
  --agent scripted \
  --script examples/scripted-hello.yaml \
  --policy examples/policy.strict.yaml \
  --workspace examples/workspace \
  --audit /tmp/sandboxkit-audit.jsonl
```

You should see the script finish, `examples/workspace/hello.txt` appear, and
JSONL events in `/tmp/sandboxkit-audit.jsonl`.

Inspect the log:

```bash
sandboxkit audit /tmp/sandboxkit-audit.jsonl
```

Validate a policy:

```bash
sandboxkit policy validate examples/policy.strict.yaml
```

See backends:

```bash
sandboxkit backends
```

## Docker backend

If Docker is installed and running:

```bash
sandboxkit run \
  --backend docker \
  --agent scripted \
  --script examples/scripted-hello.yaml \
  --policy examples/policy.strict.yaml \
  --workspace examples/workspace
```

`--backend auto` (the default) uses Docker when `docker info` succeeds and
falls back to `local` otherwise. The local fallback prints a warning.

Docker runs are started with:

- `--network none` unless the policy enables network
- memory, CPU, and PID limits from the policy
- `--cap-drop ALL` and `--security-opt no-new-privileges`
- `--read-only` root filesystem and a small `/tmp` tmpfs
- workspace bind-mounted at `/workspace`
- the current user's uid/gid, so the bind-mounted workspace stays writable

The image must already contain the allow-listed commands. The default image
is `python:3.12-slim`.

## OpenAI-compatible agent

```bash
export OPENAI_API_KEY=...
# optional:
# export OPENAI_BASE_URL=https://api.openai.com/v1
# export OPENAI_MODEL=gpt-4o-mini

sandboxkit run \
  --backend local \
  --agent openai \
  --task "List the workspace and write a one-line summary to summary.txt" \
  --policy examples/policy.research.yaml \
  --workspace examples/workspace
```

The model never receives a raw shell. It can only call the harness tools.
Denied actions are returned to the model as tool results and written to the
audit log.

## Policy file

```yaml
name: strict
timeout_seconds: 10
max_output_bytes: 32768
max_steps: 12

network:
  enabled: false
  allowed_domains: []
  allowed_schemes: ["https"]

filesystem:
  allow_write: true
  denied_globs:
    - "**/.ssh/**"
    - "**/.env"

commands:
  allow: [echo, ls, cat, pwd, python3]
  deny: [sudo, rm, curl, wget, ssh]

resources:
  memory_mb: 128
  cpus: 0.5
  pids: 32
  docker_image: python:3.12-slim
```

Rules of thumb:

- Deny wins over allow.
- An empty command allow list means no shell commands.
- File tools are always workspace-jailed; deny globs hide extra paths.
- Network stays off until `network.enabled` is true **and** a domain matches.

## Audit log

Each line is a JSON object with `ts`, `run_id`, `seq`, and `event`. Events
include `run_start`, `agent_action`, `tool_result`, `run_limit`, and
`run_end`. Denied tools are logged with `"denied": true`.

## Development

```bash
pip install -e ".[dev]"
ruff check src tests
pytest
```

Tests do not need network access, API keys, or Docker.

## License

MIT. See [LICENSE](LICENSE).

## Security

See [SECURITY.md](SECURITY.md). Please do not over-claim what this harness
can contain.
