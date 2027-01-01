'use strict';

const fs = require('fs');
const path = require('path');
const { AuditChain } = require('./receipts');
const { TaintRegistry } = require('./taint_gate');
const { verifyPolicyFile } = require('./policy_sig');

function esc(str) {
  return String(str === undefined || str === null ? '' : str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/**
 * Generates an executive, tamper-evident Audit Proof Report (HTML + JSON summary)
 * verifying the Ed25519 receipt chain, signed capability policy, and taint gate state.
 */
function generateAuditReport({ relicDir, publicKeyPem, outHtmlPath = null }) {
  const policyPath = path.join(relicDir, 'relic.policy.json');
  const chain = new AuditChain({ dir: relicDir, publicKeyPem });
  const chainVerify = AuditChain.verify(chain.receipts, publicKeyPem, {
    allowEmpty: true,
    corruptLines: chain.corruptLines
  });
  const policyVerify = verifyPolicyFile({ policyPath, publicKeyPem });
  const taintReg = new TaintRegistry({ dir: relicDir, publicKeyPem });
  const taintGate = taintReg.verifyBeforeExecution();

  const stats = {
    totalReceipts: chain.receipts.length,
    allowed: 0,
    blocked: 0,
    folded: 0,
    rolledBack: 0,
    taintEvents: 0,
    totalSpendCents: 0
  };
  for (const r of chain.receipts) {
    if (r.verdict === 'ALLOWED') stats.allowed++;
    else if (r.verdict === 'BLOCKED' || r.verdict === 'BLOCK_SINK' || r.verdict === 'REQUIRE_HUMAN_CONFIRM') stats.blocked++;
    else if (r.verdict === 'CONTEXT_FOLDED') stats.folded++;
    else if (r.verdict === 'ROLLED_BACK') stats.rolledBack++;
    else if (r.verdict === 'TAINT_RECORDED') stats.taintEvents++;
    if (r.verdict === 'ALLOWED' && Number.isInteger(r.costCents)) stats.totalSpendCents += r.costCents;
  }

  const summary = {
    generatedAt: new Date().toISOString(),
    relicVersion: '2.0.0-private',
    chainIntegrity: chainVerify,
    policySignature: policyVerify,
    taintGate: { ok: taintGate.ok, verdict: taintGate.verdict, blockedCount: taintGate.blocked.length, stateHash: taintGate.stateHash },
    stats
  };

  const rowsHtml = chain.receipts.slice(-50).reverse().map((r) => `
    <tr>
      <td class="mono">#${esc(r.seq)}</td>
      <td class="mono">${esc(r.ts)}</td>
      <td class="mono">${esc(r.tool)}</td>
      <td><span class="badge ${r.verdict === 'ALLOWED' || r.verdict === 'CONTEXT_FOLDED' ? 'ok' : 'blk'}">${esc(r.verdict)}</span></td>
      <td class="mono">${esc((r.violations || []).join(', ') || '—')}</td>
      <td class="mono">${esc(String(r.entryHash || '').slice(0, 14))}…</td>
    </tr>`).join('');

  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Relic Firewall — Cryptographic Execution Audit Report</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif; background: #fff; color: #0a0a0a; margin: 0; padding: 40px 24px; line-height: 1.5; }
  .wrap { max-width: 1020px; margin: 0 auto; }
  header { border-bottom: 2px solid #0a0a0a; padding-bottom: 16px; margin-bottom: 28px; display: flex; justify-content: space-between; align-items: baseline; }
  h1 { font-size: 24px; margin: 0; letter-spacing: -0.02em; }
  .meta { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: #525252; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 28px; }
  .card { border: 1px solid #0a0a0a; padding: 14px; }
  .label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: #525252; }
  .val { font-size: 22px; font-weight: 700; margin-top: 4px; font-family: ui-monospace, monospace; }
  .status-row { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-bottom: 28px; }
  .pill { border: 1px solid #0a0a0a; padding: 12px; font-size: 13px; }
  .ok { background: #0a0a0a; color: #fff; }
  .blk { background: #fff; color: #0a0a0a; border: 1px solid #0a0a0a; }
  .badge { display: inline-block; padding: 2px 7px; font-size: 11px; font-weight: 600; font-family: ui-monospace, monospace; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { border-bottom: 1px solid #e5e5e5; padding: 9px 8px; text-align: left; }
  th { border-bottom: 2px solid #0a0a0a; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>RELIC FIREWALL — EXECUTION AUDIT PROOF</h1>
    <div class="meta">Generated ${esc(summary.generatedAt)} · v2.0.0-private</div>
  </header>

  <div class="status-row">
    <div class="pill"><strong>Ed25519 Audit Chain:</strong> ${chainVerify.ok ? 'VERIFIED' : 'FAILED (' + esc(chainVerify.error) + ')'}<br><span class="mono">Head: ${esc(String(chainVerify.headHash || '').slice(0, 20))}…</span></div>
    <div class="pill"><strong>Signed Policy Manifest:</strong> ${policyVerify.ok ? 'VERIFIED (' + esc(policyVerify.signer) + ')' : esc(policyVerify.code)}<br><span class="mono">SHA-256: ${esc(String(policyVerify.policySha256 || '—').slice(0, 20))}…</span></div>
    <div class="pill"><strong>Write-Through Taint Gate:</strong> ${taintGate.ok ? 'CLEAN (ALLOW)' : 'BLOCKED (' + taintGate.blocked.length + ' sink)'}<br><span class="mono">State: ${esc(taintGate.stateHash.slice(0, 20))}…</span></div>
  </div>

  <div class="grid">
    <div class="card"><div class="label">Total Receipts</div><div class="val">${stats.totalReceipts}</div></div>
    <div class="card"><div class="label">Blocked / Gated</div><div class="val">${stats.blocked}</div></div>
    <div class="card"><div class="label">Context-Folded</div><div class="val">${stats.folded}</div></div>
    <div class="card"><div class="label">Verified Spend</div><div class="val">$${(stats.totalSpendCents / 100).toFixed(2)}</div></div>
  </div>

  <h2 style="font-size:15px;text-transform:uppercase;letter-spacing:0.06em;margin-bottom:10px;">Recent Signed Receipts (Latest 50)</h2>
  <table>
    <thead><tr><th>Seq</th><th>Timestamp</th><th>Tool</th><th>Verdict</th><th>Violations</th><th>Entry Hash</th></tr></thead>
    <tbody>${rowsHtml || '<tr><td colspan="6" class="mono">No receipts recorded yet.</td></tr>'}</tbody>
  </table>
</div>
</body>
</html>`;

  if (outHtmlPath) {
    fs.mkdirSync(path.dirname(path.resolve(outHtmlPath)), { recursive: true });
    fs.writeFileSync(outHtmlPath, html, 'utf8');
  }
  return { ok: true, summary, html, outHtmlPath };
}

module.exports = { generateAuditReport };
