# Security Model & Trust Boundaries — Relic Firewall

Relic Firewall (`v1.1.0`) is designed to be honest about what it guarantees deterministically vs. what is heuristic or requires OS-level isolation.

## 1. Trust Boundary (Read This First)
- **Ledger & key isolation (`RELIC_STATE_DIR`):** By default, `relic init` stores `ed25519.key.pem`, `relic.policy.json`, and `audit.jsonl` in `./.relic/`. If an autonomous agent has full filesystem write access to the current working directory, it could modify or delete `./.relic/`. For real tamper-evidence and persistent daily spend enforcement, set `RELIC_STATE_DIR=/path/outside/agent/workspace` (for example, a directory owned by a separate user or read-only to the agent) and pin the head hash with `relic verify --expect-head <sha256>`.
- **Spend cap reconciliation:** In proxy mode (`relic wrap`), spend caps enforce declared `costCents`. In SDK mode (`RelicFirewall.execute`), executors can return `{ actualCostCents }` for two-phase post-execution reconciliation.

## 2. Deterministic vs. Heuristic Controls
- **Deterministic controls:** Tool allowlisting (`policy.allowedTools`), quarantined tool blocking on `tools/call`, integer-cent spend reservation & in-flight idempotency coalescing (scoped per tool), `512 KB` fail-closed payload cap, `git stash create` rollback without committing `.env`/`.relic/`, atomic `audit.lock` multi-writer locking, `Host`/`Origin` DNS-rebinding checks on `relic ui`, and SHA-256 + Ed25519 hash-chain verification.
- **Heuristic controls:** SQL, shell, secret/credential, and prompt-injection scanners use regex + NFKC + Base64/hex de-obfuscation heuristics. They catch common evasion patterns quickly (`< 1 ms`), but are **not** a substitute for least-privilege DB roles, OS sandboxing, or semantic NLP review.

## 3. Reporting a Vulnerability
Please open a GitHub Security Advisory or private report on [github.com/Arna07Nandi/relic/security](https://github.com/Arna07Nandi/relic/security) with a minimal reproduction script.
