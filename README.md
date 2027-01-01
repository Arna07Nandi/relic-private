# Relic Firewall — Proof-Carrying MCP Execution Firewall & Context-Folding Proxy

[![CI](https://github.com/Arna07Nandi/relic/actions/workflows/ci.yml/badge.svg)](https://github.com/Arna07Nandi/relic/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/relic-firewall.svg)](https://www.npmjs.com/package/relic-firewall)
[![License: MIT](https://img.shields.io/badge/License-MIT-black.svg)](https://github.com/Arna07Nandi/relic/blob/main/LICENSE)

![Relic Firewall CLI Demo](./relic-demo.svg)

Zero-dependency **Model Context Protocol (MCP) Wrapper, Deterministic Context-Folding Engine, CLI, Local Console & SDK** (Node.js `>= 18`, `0` external dependencies) that sits locally in front of any AI coding agent (Claude Code, Cursor, Codex, Gemini, Ollama) to:
1. **Cut MCP response token bloat deterministically (`--fold`)** — folds unfocused JS/TS/Go/Rust/Java/C/Python function bodies and oversized JSON arrays with 100% syntactic validity (`vm.Script` / `ast.parse` / `JSON.parse` verified) in `< 3 ms/file`.
2. **Block rogue execution in `< 1 ms`** — enforces tool allowlists, OWASP `tools/list` poisoning quarantine, synchronous integer-cent spend caps, tool-scoped idempotency, safe Git auto-rollback, and **Ed25519 hash-chained receipts**.

**Interactive docs & live browser attack sandbox:** [arna07nandi.github.io/relic](https://arna07nandi.github.io/relic/)

## Quick Start (Zero Dependencies · Node >= 18)
```bash
# 1. Initialize Ed25519 keypair + full policy config
#    Tip: set RELIC_STATE_DIR=/path/outside/workspace so agents cannot edit .relic/
npx relic-firewall init

# 2. Wrap ANY existing MCP server with Guardrails + Deterministic Context-Folding
npx relic-firewall wrap --fold -- npx -y @modelcontextprotocol/server-filesystem .

# 3. Preview deterministic token savings on any local code or JSON file
npx relic-firewall fold src/policy.js --focus scanToolMetadata --json

# 4. Guard AI code edits with safe Git rollback (uses git stash create; never commits .env or keys)
npx relic-firewall guard --test "npm test" -- node agent_edit.js

# 5. Open the localhost-only live SSE console (127.0.0.1:4310, DNS-rebinding protected)
npx relic-firewall ui

# 6. Strictly verify the Ed25519 hash chain (fails on empty, corrupt lines, or head mismatch)
npx relic-firewall verify --expect-head <sha256-head-hash>
```

## Connect to Claude Code / Cursor (`mcp.json`)
```json
{
  "mcpServers": {
    "fs-guarded-folded": {
      "command": "npx",
      "args": ["-y", "relic-firewall", "wrap", "--fold", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

## Verified Benchmarks (Node.js >= 18, Zero Dependencies)
| Workload | Measured Result | Syntax / Integrity |
| :--- | :--- | :--- |
| **Policy Check (3s burst)** | `140,614 req/s` (`0.006 ms` p50, `0.019 ms` p99) | Deterministic |
| **Signed + Disk JSONL (3s burst)** | `1,542 req/s` (`0.616 ms` p50, `1.06 ms` p99) | Ed25519 + SHA-256 chain |
| **Context-Fold: 9 JS source files (`src/*.js`)** | `14,995 -> 2,844` tok (**-81.0%**) in `21.84 ms` | `100%` `vm.Script` valid |
| **Context-Fold: 500-row JSON MCP payload** | `20,895 -> 285` tok (**-98.6%**) in `3.18 ms` | `100%` `JSON.parse` valid |
| **Context-Fold: Live MCP stdio proxy (`--fold`)** | `13,159 -> 4,581` bytes (**-65.2%**, focused symbol intact) | Signed `CONTEXT_FOLDED` receipt |

## Security Model (Honest Boundaries)
- **Deterministic controls:** Tool allowlisting, `tools/list` quarantine enforcement on `tools/call`, synchronous integer-cent spend locks, tool-scoped idempotency, `512 KB` fail-closed payload cap, `2 MB` fail-safe context-folding cap, atomic `audit.lock` multi-writer serialization, DNS-rebinding `Host`/`Origin` checks, and SHA-256 + Ed25519 receipt verification.
- **Heuristic controls:** SQL, shell, credential (`ghp_`, `xoxb-`, `AIza`, `sk_live_`, `npm_`, JWT, DB URIs), and prompt-injection pattern scanners (with NFKC + Base64/hex expansion).
- **Isolation:** Keep `RELIC_STATE_DIR` outside the agent's writable directory for real tamper-evidence and persistent daily caps. See [SECURITY.md](./SECURITY.md).

## Run Full Test Suite (29/29 Probes: Red-Team + Adversarial + Audit Regressions + Context-Fold Stress)
```bash
npm test
```

## License
MIT
