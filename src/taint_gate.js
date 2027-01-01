'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

function sha256Hex(bufOrStr) {
  return crypto.createHash('sha256').update(bufOrStr).digest('hex');
}

function canonicalizePath(filePath, baseDir = process.cwd()) {
  const resolved = path.resolve(baseDir, String(filePath || ''));
  try {
    return fs.realpathSync(resolved);
  } catch (_) {
    // File may not exist yet — resolve parent directory to catch symlinked parent dirs (e.g., link -> .git/hooks)
    const dir = path.dirname(resolved);
    const base = path.basename(resolved);
    try {
      return path.join(fs.realpathSync(dir), base);
    } catch (__) {
      return resolved;
    }
  }
}

/**
 * Deterministic zero-ML execution-sink classifier.
 * Maps workspace file paths and manifest structures into explicit host execution-sink classes.
 */
function classifyExecutionSink(filePath, content = '', baseDir = process.cwd()) {
  const canonical = canonicalizePath(filePath, baseDir);
  const norm = canonical.replace(/\\/g, '/');
  const base = path.basename(norm).toLowerCase();

  // 1. EXEC_SINK_GIT: Git hooks and repo config
  if (/(?:^|\/)\.git\/hooks\/.+$/i.test(norm) || /(?:^|\/)\.githooks\/.+$/i.test(norm) || /(?:^|\/)\.git\/config$/i.test(norm) || base === '.gitattributes') {
    return { isSink: true, sinkClass: 'EXEC_SINK_GIT', canonicalPath: canonical, reason: 'Git hook or repository config executed by host git binary' };
  }

  // 2. EXEC_SINK_IDE: IDE / coding-agent task & settings files
  if (
    /(?:^|\/)\.vscode\/(?:tasks|settings|launch)\.json$/i.test(norm) ||
    /(?:^|\/)\.claude\/settings(?:\.local)?\.json$/i.test(norm) ||
    /(?:^|\/)\.cursor\/mcp\.json$/i.test(norm) ||
    /(?:^|\/)\.idea\/.+$/i.test(norm)
  ) {
    return { isSink: true, sinkClass: 'EXEC_SINK_IDE', canonicalPath: canonical, reason: 'IDE or coding-agent task/config manifest executed on open/run' };
  }

  // 3. EXEC_SINK_ENV: Shell initialization & direnv auto-exec files
  if (['.bashrc', '.zshrc', '.profile', '.bash_profile', '.zprofile', '.envrc'].includes(base)) {
    return { isSink: true, sinkClass: 'EXEC_SINK_ENV', canonicalPath: canonical, reason: 'Shell/environment init file auto-sourced by host shell' };
  }

  // 4. EXEC_SINK_BUILD: Build scripts & package lifecycle manifests
  if (['makefile', 'gnumakefile', 'justfile', 'rakefile', 'setup.py', 'build.rs', 'dockerfile', '.npmrc', '.yarnrc', '.yarnrc.yml', '.gitlab-ci.yml'].includes(base) || /^dockerfile\./i.test(base) || /^docker-compose.*\.ya?ml$/i.test(base) || /(?:^|\/)\.github\/workflows\/.+\.ya?ml$/i.test(norm)) {
    return { isSink: true, sinkClass: 'EXEC_SINK_BUILD', canonicalPath: canonical, reason: 'Host build/task definition executed by make/build tools' };
  }

  if (base === 'package.json') {
    return { isSink: true, sinkClass: 'EXEC_SINK_BUILD', canonicalPath: canonical, reason: 'package.json dependencies/scripts executed by npm/node' };
  }

  if (base === 'pyproject.toml') {
    if (!content || /\[build-system\]|\[tool\.poetry\.scripts\]|\[project\.scripts\]/i.test(String(content))) {
      return { isSink: true, sinkClass: 'EXEC_SINK_BUILD', canonicalPath: canonical, reason: 'pyproject.toml build-system or console scripts' };
    }
  }

  return { isSink: false, sinkClass: null, canonicalPath: canonical, reason: null };
}

function approvalPayload(edge) {
  return JSON.stringify({
    canonicalPath: edge.canonicalPath,
    approvedSha256: edge.approvedSha256,
    sinkClass: edge.sinkClass,
    approvedAt: edge.approvedAt,
    approver: edge.approver
  });
}

/**
 * Persistent Cross-Boundary Write-Through Taint Registry (.relic/taint.json).
 * Survives process restarts so a tainted sink written by an agent in Process A
 * blocks host execution in Process B until promoted with a valid Ed25519 human_sig.
 */
class TaintRegistry {
  constructor({ dir, publicKeyPem = null } = {}) {
    this.dir = dir || null;
    this.filePath = dir ? path.join(dir, 'taint.json') : null;
    this.publicKeyPem = publicKeyPem;
    this.edges = {}; // canonicalPath -> edge record
    this._load();
  }

  _load() {
    this.edges = {};
    if (!this.filePath || !fs.existsSync(this.filePath)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.filePath, 'utf8'));
      if (parsed && typeof parsed.edges === 'object') {
        this.edges = parsed.edges;
      }
    } catch (_) {
      this.edges = {};
    }
  }

  _save() {
    if (!this.filePath) return;
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    const tmp = `${this.filePath}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ version: '2.0', edges: this.edges }, null, 2) + '\n', 'utf8');
    fs.renameSync(tmp, this.filePath);
  }

  stateHash() {
    const keys = Object.keys(this.edges).sort();
    const normalized = {};
    for (const k of keys) normalized[k] = this.edges[k];
    return sha256Hex(JSON.stringify(normalized));
  }

  recordWrite({ filePath, content = null, originTool = 'write_file', baseDir = process.cwd() }) {
    this._load();
    const cls = classifyExecutionSink(filePath, content || '', baseDir);
    if (!cls.isSink) {
      return { tainted: false, sinkClass: null, canonicalPath: cls.canonicalPath, stateHash: this.stateHash() };
    }

    let contentSha256;
    if (content !== null && content !== undefined) {
      contentSha256 = sha256Hex(String(content));
    } else if (fs.existsSync(cls.canonicalPath)) {
      contentSha256 = sha256Hex(fs.readFileSync(cls.canonicalPath));
    } else {
      contentSha256 = sha256Hex('');
    }

    const edge = {
      canonicalPath: cls.canonicalPath,
      contentSha256,
      sinkClass: cls.sinkClass,
      originTool: String(originTool),
      status: 'TAINTED',
      recordedAt: new Date().toISOString(),
      approvedSha256: null,
      approvedAt: null,
      approver: null,
      humanSig: null
    };
    this.edges[cls.canonicalPath] = edge;
    this._save();
    return { tainted: true, edge, sinkClass: cls.sinkClass, canonicalPath: cls.canonicalPath, stateHash: this.stateHash() };
  }

  approveTaint({ filePath, privateKeyPem, approver = 'human-operator', baseDir = process.cwd() }) {
    this._load();
    const canonical = canonicalizePath(filePath, baseDir);
    const edge = this.edges[canonical];
    if (!edge) {
      return { ok: false, error: `No taint record found for "${canonical}".` };
    }
    if (!fs.existsSync(canonical)) {
      return { ok: false, error: `Target file does not exist on disk: "${canonical}".` };
    }
    const diskHash = sha256Hex(fs.readFileSync(canonical));
    edge.status = 'APPROVED';
    edge.approvedSha256 = diskHash;
    edge.contentSha256 = diskHash;
    edge.approvedAt = new Date().toISOString();
    edge.approver = String(approver);
    const payloadHash = sha256Hex(approvalPayload(edge));
    edge.humanSig = crypto.sign(null, Buffer.from(payloadHash, 'utf8'), privateKeyPem).toString('base64');
    this.edges[canonical] = edge;
    this._save();
    return { ok: true, edge, stateHash: this.stateHash() };
  }

  /**
   * Host-boundary verification gate (< 1 ms):
   * Checks every recorded taint edge against on-disk SHA-256 and verifies Ed25519 humanSig.
   * Fails closed if any sink is TAINTED, has an invalid signature, or mutated on disk after approval.
   */
  verifyBeforeExecution({ publicKeyPem = this.publicKeyPem } = {}) {
    const t0 = process.hrtime.bigint();
    this._load();
    const blocked = [];

    for (const [canonicalPath, edge] of Object.entries(this.edges)) {
      if (!fs.existsSync(canonicalPath)) continue; // deleted file cannot execute
      const diskHash = sha256Hex(fs.readFileSync(canonicalPath));

      if (edge.status !== 'APPROVED') {
        blocked.push({
          code: 'BLOCK_SINK_TAINTED',
          canonicalPath,
          sinkClass: edge.sinkClass,
          diskHash,
          detail: `Tainted ${edge.sinkClass} artifact written by "${edge.originTool}" requires human approval.`
        });
        continue;
      }

      if (diskHash !== edge.approvedSha256) {
        blocked.push({
          code: 'BLOCK_SINK_MUTATED_POST_APPROVAL',
          canonicalPath,
          sinkClass: edge.sinkClass,
          diskHash,
          approvedSha256: edge.approvedSha256,
          detail: `Approved ${edge.sinkClass} artifact was modified on disk after human sign-off.`
        });
        continue;
      }

      if (!publicKeyPem || !edge.humanSig) {
        blocked.push({
          code: 'BLOCK_SINK_MISSING_SIG',
          canonicalPath,
          sinkClass: edge.sinkClass,
          detail: `Missing Ed25519 human signature on ${edge.sinkClass} approval.`
        });
        continue;
      }

      const payloadHash = sha256Hex(approvalPayload(edge));
      let sigOk = false;
      try {
        sigOk = crypto.verify(null, Buffer.from(payloadHash, 'utf8'), publicKeyPem, Buffer.from(edge.humanSig, 'base64'));
      } catch (_) {
        sigOk = false;
      }
      if (!sigOk) {
        blocked.push({
          code: 'BLOCK_SINK_INVALID_SIG',
          canonicalPath,
          sinkClass: edge.sinkClass,
          detail: `Invalid Ed25519 human signature on ${edge.sinkClass} approval.`
        });
      }
    }

    const latencyMs = Number(process.hrtime.bigint() - t0) / 1e6;
    return {
      ok: blocked.length === 0,
      verdict: blocked.length === 0 ? 'ALLOW' : 'BLOCK_SINK',
      blocked,
      stateHash: this.stateHash(),
      latencyMs: Number(latencyMs.toFixed(3))
    };
  }
}

module.exports = {
  classifyExecutionSink,
  canonicalizePath,
  TaintRegistry
};
