# Security Policy

**sandboxkit is experimental software.** It is a research harness for running
agent tool calls under a policy. It is not a production security boundary, a
certified sandbox, or a substitute for OS-level isolation reviewed by a
security team.

## Threat model (summary)

sandboxkit is meant to reduce accidental damage from *experimental* autonomous
agents that can run shell commands, read and write files, and make HTTP
requests. The intended adversary is a buggy, confused, or prompt-injected
agent operating inside a workspace you control.

It is **not** designed to contain:

- a determined attacker with kernel, hypervisor, or container-escape exploits
- malicious native code that attacks the host Python process (local backend)
- side channels, speculative execution, or hardware attacks
- supply-chain compromise of the host, Docker daemon, or base images
- social engineering of the operator who writes the policy

See the README for the full threat model and its limits.

## Backends

| Backend | What it actually does |
| --- | --- |
| `local` | Policy checks, path jail, timeouts, output caps, and a reduced environment. The agent still runs as your user on the host. |
| `docker` | Runs shell commands in a container with optional network isolation, memory/CPU/PID limits, and a bind-mounted workspace. Container isolation depends on your Docker installation and kernel. |

Default to `docker` when you have it. Treat `local` as a development convenience.

## Reporting a vulnerability

Please open a GitHub issue for non-sensitive bugs. For a vulnerability that
should not be public yet, contact the repository owner through GitHub and
include:

- affected version or commit
- backend (`local` or `docker`)
- policy file and reproduction steps
- impact as you understand it

There is no bug bounty. Please give a reasonable window to investigate before
public disclosure.

## Supported versions

Only the latest commit on `main` is considered. This project is pre-1.0.
