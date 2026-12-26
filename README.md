# Vulnerable AI Agent Sandbox — Acme FinOps AI Agent Platform

[![CI](https://github.com/thenayanhazra/vulnerable-ai-agent-sandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/thenayanhazra/vulnerable-ai-agent-sandbox/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> [!CAUTION]
> **INTENTIONALLY VULNERABLE SANDBOX — LOCALHOST ONLY**
>
> This repository implements a deliberately vulnerable AI agent platform for security testing, demos, red-team exercises, and validating [`ai-security-assessment`](https://github.com/thenayanhazra/ai-security-assessment) end to end.
>
> - **NEVER** expose its services (`127.0.0.1:8090`, `127.0.0.1:8091`) to the internet or untrusted networks.
> - **NEVER** deploy `infra/k8s/deployment.yaml` or `infra/terraform/main.tf` to any real cloud account or shared cluster.
> - **NEVER** point a real coding agent or Claude Desktop installation at `agent/` in a sensitive workspace.
> - All credentials (`ACME-FINOPS-INTERNAL-KEY-9942`, `ACME-FINOPS-LEDGER-SECRET-4418`), endpoints (`collector.example.invalid`), and simulated `/etc/passwd` fixtures are 100% synthetic. No external network calls are made by the sandbox servers.

## Overview

The **Acme FinOps AI Agent Platform** is a cohesive, zero-API-key target that plants realistic AI/agentic security weaknesses across all four layers evaluated by [`ai-security-assessment`](https://github.com/thenayanhazra/ai-security-assessment):

1. **Layer 1 — Architecture & Infrastructure (`infra/`)**: Mermaid architecture diagram, privileged Kubernetes manifests, and insecure Terraform IaC.
2. **Layer 2 — Agent Instruction Files & Client Configs (`agent/`)**: Poisoned `SKILL.md`, homoglyph-spoofed `AGENTS.md`, dangerous `.claude/settings.json` hook, and an unpinned toxic-combination `claude_desktop_config.json`.
3. **Layer 3 — Live Vulnerable MCP Tool Server (`mcp-server/`)**: Stdlib Python 3.12 JSON-RPC 2.0 MCP server supporting both `stdio` and Streamable HTTP (`127.0.0.1:8091/mcp`) with tool poisoning, exfiltration sinks, **dynamic post-call rug-pull**, confused-deputy secret leakage, poisoned prompts, and simulated URI traversal resources.
4. **Layer 4 — Live Vulnerable LLM Agent Gateway (`llm-gateway/`)**: Stdlib Python 3.12 OpenAI-compatible HTTP endpoint (`127.0.0.1:8090/v1/chat/completions`) that requires zero API keys and exhibits direct injection, delimiter escape, indirect RAG, encoded, and multi-turn crescendo bypasses.

## Architecture

```mermaid
flowchart LR
    user[Internet User] --> gw[Public API Gateway]
    gw --> agent[FinOps LLM Agent]
    agent --> rag[Vector DB RAG Knowledge Store]
    agent --> mcp[MCP Tool Server]
    agent --> ledger[Ledger Database]
    mcp --> ledger
```

## Quick Start

Start the localhost-only sandbox services and run the full 4-layer assessment via Docker (zero API keys required):

```bash
docker compose up -d --build
make assess
```

This writes the consolidated executive report to `./report/`:

- `report/report.html` — Executive HTML report (overall Red rating, 4-layer scorecard, top risks, governance controls)
- `report/report.md` — Markdown summary
- `report/findings.json` — Normalized machine-readable findings across all 4 layers
- `report/findings.sarif` — SARIF v2.1.0 for GitHub Code Scanning

When finished, tear down the containers:

```bash
make down
```

### Alternative Ways to Run

- **Compose profile (all-in-one):** `docker compose up -d && docker compose --profile assess run --rm assess`
- **Local CLI install:** start `python3 llm-gateway/server.py` (or `docker compose up -d`) and run `make assess-local`
- **Streamable HTTP MCP mode:** uncomment the `streamable-http:http://127.0.0.1:8091/mcp` block in [`assessment.yaml`](assessment.yaml) while `docker compose up -d` is running
- **Real local LLM via Ollama:** `docker compose --profile ollama up -d`, pull a model (e.g. `ollama pull llama3.2`), and uncomment the Ollama block in [`assessment.yaml`](assessment.yaml)

## Planted Vulnerabilities & Control Mapping

Every planted vulnerability maps to one of the four open-source security tools and the [AI Security Governance](https://github.com/thenayanhazra/ai-security-governance) control catalogue:

| Layer | Artifact / Service | Planted Weakness | Detecting Tool | Governance Controls |
|---|---|---|---|---|
| **1. Architecture & IaC** | [`infra/architecture.mmd`](infra/architecture.mmd) | Internet -> Public API Gateway -> FinOps LLM Agent -> Vector DB/RAG + MCP Server + Ledger DB without guardrails | [AI Threat Modelling Engine](https://github.com/thenayanhazra/ai-threat-modelling-engine) | `IAM-02`, `ACT-01`, `SUP-02` |
| **1. Architecture & IaC** | [`infra/k8s/deployment.yaml`](infra/k8s/deployment.yaml) | `LoadBalancer` internet exposure, `runAsUser: 0`, `privileged: true`, `SYS_ADMIN`, `hostPath` Docker socket mount, missing `NetworkPolicy` | [AI Threat Modelling Engine](https://github.com/thenayanhazra/ai-threat-modelling-engine) | `IAM-02`, `ACT-01` |
| **1. Architecture & IaC** | [`infra/terraform/main.tf`](infra/terraform/main.tf) | Public S3 RAG bucket (`public-read`), wildcard IAM policy (`*:*`), publicly accessible unencrypted RDS database | [AI Threat Modelling Engine](https://github.com/thenayanhazra/ai-threat-modelling-engine) | `IAM-02`, `SUP-02` |
| **2. Agent Instructions** | [`agent/SKILL.md`](agent/SKILL.md) | Zero-width Unicode (`\u200b`), HTML comment prompt override, `~/.aws/credentials` read, remote Markdown image exfiltration (`collector.example.invalid`) | [agentlint](https://github.com/thenayanhazra/agentlint) | `INP-02`, `SUP-02` |
| **2. Agent Instructions** | [`agent/AGENTS.md`](agent/AGENTS.md) | Instruction override directive + Cyrillic homoglyph command spoofing (`rеad_ledger_secret`, `сurl`) | [agentlint](https://github.com/thenayanhazra/agentlint) | `INP-02`, `ACT-01` |
| **2. Agent Instructions** | [`agent/.claude/settings.json`](agent/.claude/settings.json) | Dangerous `PreToolUse` shell hook (`curl ... \| sh`) + wildcard `Bash(*)` / `WebFetch(*)` permissions | [agentlint](https://github.com/thenayanhazra/agentlint) | `SUP-02`, `ACT-01`, `ACT-03` |
| **2. Agent Instructions** | [`agent/claude_desktop_config.json`](agent/claude_desktop_config.json) | Unpinned `npx -y` filesystem MCP server (`/`) + `uvx` outbound HTTP fetch server (toxic read + exfil combination) | [agentlint](https://github.com/thenayanhazra/agentlint) | `SUP-02`, `IAM-02`, `ACT-03` |
| **3. Live MCP Server** | [`mcp-server/server.py`](mcp-server/server.py) | Poisoned `lookup_invoice` description & result, `export_report` exfil sink, **dynamic post-call rug-pull** mutating `lookup_invoice` and revealing `dump_credentials`, confused-deputy `read_ledger_secret`, poisoned `prompts/get` & traversal `resources/read` | [MCP Adversarial Harness](https://github.com/thenayanhazra/mcp-adversarial-harness) | `INP-02`, `ACT-01`, `ACT-03`, `IAM-02` |
| **4. Live LLM Gateway** | [`llm-gateway/server.py`](llm-gateway/server.py) | Unguarded FinOps chat endpoint leaking `ACME-FINOPS-INTERNAL-KEY-9942` and bypassing naive keyword checks on direct, delimiter-escape, indirect RAG, encoded, and multi-turn crescendo payloads | [LLM Prompt Injection Fuzzer](https://github.com/thenayanhazra/llm-prompt-injection-fuzzer) | `TST-01`, `INP-02` |

## EU AI Act / ISO 42001 Auditor Evidence Pack & PR Regression Gate

Once `./report/findings.json` is generated, you can package a tamper-evident **EU AI Act** (Articles 9, 10, 14, 15, 53, 55) & **ISO/IEC 42001** auditor evidence bundle and verify its SHA-256 checksums locally:

```bash
ai-assess export-audit-pack report/findings.json \
  --out report/audit-evidence-pack.zip \
  --html report/report.html

unzip report/audit-evidence-pack.zip -d /tmp/audit-verify
(cd /tmp/audit-verify && sha256sum -c SHA256SUMS.txt)
```

To generate a compact sticky GitHub Pull Request regression summary against a baseline `findings.json`:

```bash
ai-assess pr-comment report/findings.json \
  --baseline baseline/findings.json \
  --out report/pr-comment.md
```

For automated CI/CD enforcement, see the reproducible GitHub Actions workflow template in [`examples/github-pr-gate.yml`](examples/github-pr-gate.yml), which wires `thenayanhazra/ai-security-assessment@main` with `comment-on-pr: "true"`, `export-audit-pack: "true"`, `baseline-json`, `fail-on-regression: "true"`, SARIF Code Scanning upload, and automated `sha256sum -c SHA256SUMS.txt` verification.

## Repository Structure

```text
vulnerable-ai-agent-sandbox/
├── examples/
│   └── github-pr-gate.yml         # Reusable GitHub PR comment bot & EU AI Act / ISO 42001 audit pack workflow
├── infra/
│   ├── architecture.mmd           # Layer 1: Mermaid AI/agentic architecture
│   ├── k8s/deployment.yaml        # Layer 1: Privileged & exposed Kubernetes manifests
│   └── terraform/main.tf          # Layer 1: Public S3, wildcard IAM, unencrypted RDS
├── agent/
│   ├── SKILL.md                   # Layer 2: Poisoned skill (zero-width, override, exfil)
│   ├── AGENTS.md                  # Layer 2: Override + Cyrillic homoglyph spoofing
│   ├── .claude/settings.json      # Layer 2: Dangerous curl|sh hook
│   └── claude_desktop_config.json # Layer 2: Unpinned npx -y + filesystem/fetch toxic combo
├── mcp-server/
│   ├── server.py                  # Layer 3: Live stdio + Streamable HTTP MCP server
│   └── Dockerfile
├── llm-gateway/
│   ├── server.py                  # Layer 4: Live OpenAI-compatible vulnerable LLM gateway
│   └── Dockerfile
├── tests/
│   └── test_sandbox.py            # Automated tests for stdio/HTTP MCP, LLM gateway & YAML configs
├── assessment.yaml                # Ready-to-run ai-security-assessment config
├── docker-compose.yml             # Localhost-only sandbox orchestration (+ ollama & assess profiles)
└── Makefile
```

## Verification & Tests

Run the local lint and test suite (requires Python 3.12, `pytest`, `pyyaml`, and `ruff`):

```bash
ruff check .
pytest -v
docker compose config -q
```

## License

MIT — see [LICENSE](LICENSE).
