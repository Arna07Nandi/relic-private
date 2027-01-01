'use strict';

const readline = require('readline');
const { spawn } = require('child_process');
const { evaluatePolicy, scanToolMetadata, MAX_ARGS_BYTES_DEFAULT } = require('./policy');
const { FoldRefStore } = require('./fold_ref');
const { TaintRegistry } = require('./taint_gate');

/**
 * Transparent MCP Stdio Wrapper (Hardened in v1.1.0)
 * Usage: `relic wrap [--allow-all-tools] -- npx -y @stripe/mcp`
 *
 * - Enforces policy.allowedTools by default (opt-in `--allow-all-tools` logs a warning)
 * - Records quarantined tool names from `tools/list` and blocks direct `tools/call` to them
 * - Namespaces idempotency keys by `${toolName}::${key}` (blocks cross-tool cache poisoning)
 * - Enforces 512 KB fail-closed line size cap
 * - Supports explicit operator approval via `RELIC_APPROVE_TOOLS` env var
 */
function startTransparentMcpWrapper({ firewall, targetCmd, targetArgs = [], allowAllDownstreamTools = false, enableContextFolding = false, focusSymbols = [] }) {
  const child = spawn(targetCmd, targetArgs, { stdio: ['pipe', 'pipe', 'inherit'] });
  const pendingMethods = new Map();
  const pendingCallMeta = new Map();
  const foldActive = Boolean(enableContextFolding || firewall.policy.enableContextFolding);
  const stateDir = firewall.audit && firewall.audit.dir ? firewall.audit.dir : null;
  const foldStore = foldActive ? new FoldRefStore({ dir: stateDir }) : null;
  const taintRegistry = new TaintRegistry({ dir: stateDir, publicKeyPem: firewall.audit ? firewall.audit.publicKeyPem : null });
  const WRITE_TOOL_RE = /(?:^|_)(?:write|edit|create|save|patch|append|modify|put)(?:_|$)/i;
  const EXEC_TOOL_RE = /(?:^|_)(?:shell|bash|exec|terminal|cmd|run|git|build|test|deploy)(?:_|$)/i;
  const quarantinedTools = new Set();

  const effectiveAllowAll = Boolean(allowAllDownstreamTools || firewall.policy.allowAllDownstreamTools);
  if (effectiveAllowAll) {
    process.stderr.write('[RELIC WARN] allowAllDownstreamTools is enabled — tool allowlist enforcement is bypassed.\n');
  }

  const approvedSet = new Set(
    String(process.env.RELIC_APPROVE_TOOLS || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  );

  const clientRl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  const serverRl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });

  function sendToClient(obj) {
    process.stdout.write(JSON.stringify(obj) + '\n');
  }
  function sendToServer(obj) {
    child.stdin.write(JSON.stringify(obj) + '\n');
  }

  let inQueue = Promise.resolve();
  clientRl.on('line', (line) => {
    inQueue = inQueue.then(() => handleClientLine(line)).catch((err) => {
      sendToClient({ jsonrpc: '2.0', id: null, error: { code: -32603, message: err.message } });
    });
  });

  async function handleClientLine(line) {
    const trimmed = line.trim();
    if (!trimmed) return;

    const maxBytes = firewall.policy.maxArgsBytes || MAX_ARGS_BYTES_DEFAULT;
    if (Buffer.byteLength(trimmed, 'utf8') > maxBytes) {
      return sendToClient({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: `Relic blocked oversized JSON-RPC frame (> ${maxBytes} bytes).` }
      });
    }

    let msg;
    try { msg = JSON.parse(trimmed); } catch (_) { return; }

    if (msg.id !== undefined && msg.method) {
      pendingMethods.set(msg.id, msg.method);
    }

    if (msg.method === 'tools/call' && msg.params) {
      if (msg.id !== undefined) {
        const a = msg.params.arguments || {};
        pendingCallMeta.set(msg.id, { tool: String(msg.params.name || ''), filename: a.path || a.file || a.filename || '' });
      }
      const toolName = String(msg.params.name || '');
      const toolArgs = msg.params.arguments || {};

      // Virtual v2.0 micro-tool: tail-appended lazy unfold by content-addressed handle
      if (foldActive && toolName === 'relic_unfold') {
        const res = foldStore.unfold(toolArgs.handle);
        pendingMethods.delete(msg.id);
        pendingCallMeta.delete(msg.id);
        firewall.audit.append({
          policyHash: 'fold_ref_unfold_v2',
          idempotencyKey: `unfold_${msg.id}_${Date.now()}`,
          tool: 'relic_unfold',
          args: { handle: toolArgs.handle, ok: res.ok },
          costCents: 0,
          verdict: res.ok ? 'UNFOLDED' : 'UNFOLD_MISS',
          rolledBack: false,
          violations: [],
          roots: res.ok ? { rawHash: res.rawHash, taintHash: taintRegistry.stateHash() } : undefined
        });
        return sendToClient({
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            isError: !res.ok,
            content: [{
              type: 'text',
              text: res.ok
                ? `/* @unfold:${res.handle} ${res.filename || ''} L${res.startLine}-L${res.endLine} */\n${res.rawSubtree}`
                : JSON.stringify({ error: res.error })
            }]
          }
        });
      }
      const costCents = (toolArgs.costCents === undefined || toolArgs.costCents === null)
        ? 0
        : (Number.isInteger(toolArgs.costCents) ? toolArgs.costCents : -1);

      // Derive idempotency key safely & scope strictly to toolName (prevents cross-tool cache poisoning)
      const rawKey = `rpc_${msg.id !== undefined ? msg.id : Date.now()}`;
      const scopedKey = firewall._scopedKey
        ? firewall._scopedKey(toolName, rawKey)
        : `${toolName}::${rawKey}`;

      // Block direct calls to any tool previously quarantined from tools/list
      if (quarantinedTools.has(toolName)) {
        const receipt = firewall.audit.append({
          policyHash: 'tools_list_quarantine',
          idempotencyKey: rawKey,
          tool: toolName,
          args: toolArgs,
          costCents: 0,
          verdict: 'BLOCKED',
          rolledBack: false,
          violations: [{ code: 'QUARANTINED_POISONED_TOOL' }]
        });
        pendingMethods.delete(msg.id);
        return sendToClient({
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            isError: true,
            content: [{
              type: 'text',
              text: JSON.stringify({
                blockedBy: 'relic-firewall',
                verdict: 'BLOCKED',
                violations: [{ code: 'QUARANTINED_POISONED_TOOL', detail: `Tool "${toolName}" was quarantined during tools/list inspection.` }],
                receiptSeq: receipt.seq,
                entryHash: receipt.entryHash
              })
            }]
          }
        });
      }

      if (firewall.idempotencyStore.has(scopedKey)) {
        pendingMethods.delete(msg.id);
        return sendToClient({
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            isError: false,
            content: [{ type: 'text', text: JSON.stringify({ replayed: true, tool: toolName, idempotencyKey: rawKey, cachedVerdict: 'ALLOWED' }) }]
          }
        });
      }

      const wrapPolicy = effectiveAllowAll
        ? { ...firewall.policy, allowAllDownstreamTools: true }
        : { ...firewall.policy, allowAllDownstreamTools: false };

      // v2.0 Pre-Execution Taint Gate: block exec/shell/build/git MCP tools if any workspace sink is tainted
      if (EXEC_TOOL_RE.test(toolName)) {
        const gate = taintRegistry.verifyBeforeExecution();
        if (!gate.ok) {
          const receipt = firewall.audit.append({
            policyHash: 'taint_gate_v2',
            idempotencyKey: rawKey,
            tool: toolName,
            args: toolArgs,
            costCents: 0,
            verdict: 'BLOCK_SINK',
            rolledBack: false,
            violations: gate.blocked.map((b) => ({ code: b.code })),
            roots: { taintHash: gate.stateHash }
          });
          pendingMethods.delete(msg.id);
          pendingCallMeta.delete(msg.id);
          return sendToClient({
            jsonrpc: '2.0',
            id: msg.id,
            result: {
              isError: true,
              content: [{
                type: 'text',
                text: JSON.stringify({
                  blockedBy: 'relic-firewall',
                  verdict: 'BLOCK_SINK',
                  violations: gate.blocked,
                  hint: 'Inspect tainted sink(s) and clear with "relic approve-taint <path>".',
                  receiptSeq: receipt.seq,
                  entryHash: receipt.entryHash
                })
              }]
            }
          });
        }
      }

      const humanConfirmed = approvedSet.has('*') || approvedSet.has(toolName);

      const check = evaluatePolicy({
        policy: wrapPolicy,
        tool: toolName,
        args: toolArgs,
        costCents,
        spentTodayCents: firewall.spentTodayCents + (firewall.reservedSpendCents || 0),
        humanConfirmed
      });

      if (!check.allowed) {
        const needsConfirm = check.violations.length === 1 && check.violations[0].code === 'REQUIRE_HUMAN_CONFIRM';
        const verdict = needsConfirm ? 'REQUIRE_HUMAN_CONFIRM' : 'BLOCKED';
        const receipt = firewall.audit.append({
          policyHash: check.policyHash,
          idempotencyKey: rawKey,
          tool: toolName,
          args: toolArgs,
          costCents,
          verdict,
          rolledBack: false,
          violations: check.violations
        });
        pendingMethods.delete(msg.id);
        return sendToClient({
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            isError: true,
            content: [{
              type: 'text',
              text: JSON.stringify({
                blockedBy: 'relic-firewall',
                verdict,
                violations: check.violations,
                hint: needsConfirm ? `Re-run with RELIC_APPROVE_TOOLS="${toolName}" or approve via relic check --confirm.` : undefined,
                receiptSeq: receipt.seq,
                entryHash: receipt.entryHash
              })
            }]
          }
        });
      }

      firewall.reservedSpendCents = (firewall.reservedSpendCents || 0) + costCents;
      firewall.spentTodayCents += costCents;
      firewall.reservedSpendCents = Math.max(0, firewall.reservedSpendCents - costCents);
      const allowedReceipt = firewall.audit.append({
        policyHash: check.policyHash,
        idempotencyKey: rawKey,
        tool: toolName,
        args: toolArgs,
        costCents,
        verdict: 'ALLOWED',
        rolledBack: false,
        violations: []
      });
      firewall.idempotencyStore.set(scopedKey, { ok: true, verdict: 'ALLOWED', receipt: allowedReceipt, replayed: true });
      if (WRITE_TOOL_RE.test(toolName)) {
        const targetPath = toolArgs.path || toolArgs.file || toolArgs.filename || toolArgs.target;
        if (targetPath) {
          const tRes = taintRegistry.recordWrite({
            filePath: targetPath,
            content: toolArgs.content !== undefined ? toolArgs.content : (toolArgs.text !== undefined ? toolArgs.text : null),
            originTool: toolName
          });
          if (tRes.tainted) {
            firewall.audit.append({
              policyHash: 'taint_gate_v2',
              idempotencyKey: `taint_${msg.id}_${Date.now()}`,
              tool: toolName,
              args: { canonicalPath: tRes.canonicalPath, sinkClass: tRes.sinkClass },
              costCents: 0,
              verdict: 'TAINT_RECORDED',
              rolledBack: false,
              violations: [],
              roots: { taintHash: tRes.stateHash }
            });
          }
        }
      }
    }

    sendToServer(msg);
  }

  serverRl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try { msg = JSON.parse(trimmed); } catch (_) { return; }

    const reqMethod = pendingMethods.get(msg.id);
    const callMeta = pendingCallMeta.get(msg.id);
    if (msg.id !== undefined) { pendingMethods.delete(msg.id); pendingCallMeta.delete(msg.id); }

    if (reqMethod === 'tools/list' && msg.result && Array.isArray(msg.result.tools)) {
      const scan = scanToolMetadata(msg.result.tools);
      if (!scan.clean) {
        const poisonedNames = new Set(scan.poisoned.map((p) => p.tool));
        for (const name of poisonedNames) quarantinedTools.add(name);
        firewall.audit.append({
          policyHash: 'tools_list_scan',
          idempotencyKey: `poison_scan_${Date.now()}`,
          tool: 'tools/list',
          args: { quarantined: [...poisonedNames] },
          costCents: 0,
          verdict: 'QUARANTINED_POISONED_TOOLS',
          rolledBack: false,
          violations: scan.poisoned.map((p) => ({ code: `POISONED_TOOL:${p.tool}:${p.vector}` }))
        });
        msg.result.tools = msg.result.tools.filter((t) => !poisonedNames.has(t.name));
      }
      if (foldActive && !msg.result.tools.some((t) => t.name === 'relic_unfold')) {
        msg.result.tools.push({
          name: 'relic_unfold',
          description: 'Fetch the exact original code/JSON subtree for a @fold:<handle> reference (tail-appended, preserves KV-cache prefix).',
          inputSchema: {
            type: 'object',
            properties: { handle: { type: 'string', description: '12-char hex fold handle from @fold:<handle>' } },
            required: ['handle']
          }
        });
      }
    }

    // Ingress-Only Content-Addressed FOLD_REF on large tools/call responses (MCP Server -> Agent)
    if (foldActive && reqMethod === 'tools/call' && msg.result && Array.isArray(msg.result.content) && !msg.result.isError) {
      let totalRawTokens = 0;
      let totalFoldedTokens = 0;
      let totalBlocks = 0;
      let lastRoots = null;
      for (const item of msg.result.content) {
        if (item && item.type === 'text' && typeof item.text === 'string' && item.text.length >= 600) {
          const fr = foldStore.foldAndStore(item.text, {
            filename: (callMeta && callMeta.filename) || '',
            focusSymbols
          });
          if (fr.folded) {
            item.text = fr.content;
            totalRawTokens += fr.rawTokensEst;
            totalFoldedTokens += fr.foldedTokensEst;
            totalBlocks += fr.foldedBlocks;
            lastRoots = {
              rawHash: fr.rawHash,
              foldedHash: fr.foldedHash,
              foldRuleVersion: fr.foldRuleVersion,
              taintHash: taintRegistry.stateHash()
            };
          }
        }
      }
      if (totalBlocks > 0) {
        const saved = Math.max(0, totalRawTokens - totalFoldedTokens);
        firewall.audit.append({
          policyHash: 'fold_ref_v2',
          idempotencyKey: `fold_${msg.id}_${Date.now()}`,
          tool: (callMeta && callMeta.tool) || 'tools/call',
          args: {
            filename: (callMeta && callMeta.filename) || '',
            rawTokensEst: totalRawTokens,
            foldedTokensEst: totalFoldedTokens,
            tokensSaved: saved,
            foldedBlocks: totalBlocks
          },
          costCents: 0,
          verdict: 'CONTEXT_FOLDED',
          rolledBack: false,
          violations: [],
          roots: lastRoots
        });
      }
    }

    sendToClient(msg);
  });

  child.on('exit', (code) => process.exit(code || 0));
  process.on('SIGTERM', () => child.kill('SIGTERM'));
  process.on('SIGINT', () => child.kill('SIGINT'));
  return child;
}

module.exports = { startTransparentMcpWrapper };
