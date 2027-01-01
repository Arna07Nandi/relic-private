'use strict';

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { TaintRegistry } = require('./taint_gate');

const SENSITIVE_BASENAMES = [
  /^\.env(?:\..+)?$/i,
  /\.pem$/i,
  /\.key$/i
];

function isSensitiveRelPath(relPath) {
  const norm = relPath.replace(/\\/g, '/');
  if (norm === '.relic' || norm.startsWith('.relic/')) return true;
  const base = path.basename(norm);
  return SENSITIVE_BASENAMES.some((re) => re.test(base));
}

function listUntracked(git) {
  const out = git(['ls-files', '--others', '--exclude-standard']);
  return new Set(out ? out.split(/\r?\n/).filter(Boolean) : []);
}

/**
 * Automatic Git Checkpoint & Rollback Guard (Hardened in v1.1.0)
 * - NEVER runs `git add -A` or `git commit --no-verify`
 * - NEVER stages or commits `.relic/`, `.env*`, `*.pem`, or `*.key`
 * - Uses `git stash create` (dangling tree object) so branch history stays clean
 *   and no `user.email` / pre-commit hook bypass is ever required.
 */
function runWithGitRollback({ repoDir, agentFn, verifyFn, firewall, idempotencyKey = `git_${Date.now()}` }) {
  const git = (args) => execFileSync('git', args, { cwd: repoDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();

  // Verify repoDir is a valid Git repository with at least one commit
  let headRef;
  try {
    headRef = git(['rev-parse', 'HEAD']);
  } catch (_) {
    return {
      ok: false,
      rolledBack: false,
      error: `Directory "${repoDir}" is not a Git repository with an initial commit.`
    };
  }

  // 1. Capture pre-agent tracked diff via `git stash create` (does NOT create a commit on branch or stage untracked secrets)
  const preStashRef = git(['stash', 'create']) || null;
  const preUntracked = listUntracked(git);

  let agentError = null;
  let verifyPassed = false;
  try {
    agentFn(repoDir);
    // v2.0 Host-Boundary Taint Gate: block host verifyFn if any recorded execution sink is tainted/unapproved
    if (firewall && firewall.audit && firewall.audit.dir) {
      const tReg = new TaintRegistry({ dir: firewall.audit.dir, publicKeyPem: firewall.audit.publicKeyPem });
      const gate = tReg.verifyBeforeExecution();
      if (!gate.ok) {
        agentError = `BLOCK_SINK: ${gate.blocked.map((b) => b.sinkClass + ':' + b.code).join(', ')}`;
        verifyPassed = false;
      } else {
        verifyPassed = Boolean(verifyFn(repoDir));
      }
    } else {
      verifyPassed = Boolean(verifyFn(repoDir));
    }
  } catch (err) {
    agentError = err.message;
    verifyPassed = false;
  }

  if (!verifyPassed) {
    // 2. Restore exact pre-agent tracked state
    git(['reset', '--hard', headRef]);
    if (preStashRef) {
      try {
        git(['stash', 'apply', '--index', preStashRef]);
      } catch (_) {
        try { git(['stash', 'apply', preStashRef]); } catch (__) {}
      }
    }

    // 3. Remove ONLY newly created untracked files (never delete pre-existing untracked files or sensitive files)
    const postUntracked = listUntracked(git);
    for (const rel of postUntracked) {
      if (!preUntracked.has(rel) && !isSensitiveRelPath(rel)) {
        const abs = path.join(repoDir, rel);
        try { fs.rmSync(abs, { recursive: true, force: true }); } catch (_) {}
      }
    }

    const receipt = firewall.audit.append({
      policyHash: 'git_rollback_guard',
      idempotencyKey,
      tool: 'git_guard',
      args: { repoDir, restoredRef: headRef, agentError },
      costCents: 0,
      verdict: 'ROLLED_BACK',
      rolledBack: true,
      violations: [{ code: agentError ? 'AGENT_EXEC_ERROR' : 'POST_TEST_FAILED' }]
    });
    return { ok: false, rolledBack: true, restoredRef: headRef, headBefore: headRef, receipt };
  }

  const receipt = firewall.audit.append({
    policyHash: 'git_rollback_guard',
    idempotencyKey,
    tool: 'git_guard',
    args: { repoDir, safeRef: headRef },
    costCents: 0,
    verdict: 'ALLOWED',
    rolledBack: false,
    violations: []
  });
  return { ok: true, rolledBack: false, safeRef: headRef, receipt };
}

module.exports = { runWithGitRollback, isSensitiveRelPath };
