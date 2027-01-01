'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const GENESIS_HASH = '0'.repeat(64);
const LOCK_STALE_MS = 10000;
const LOCK_TIMEOUT_MS = 5000;

function generateEd25519Keypair() {
  return crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function canonicalPayload(receiptWithoutSig) {
  const base = {
    seq: receiptWithoutSig.seq,
    ts: receiptWithoutSig.ts,
    prevHash: receiptWithoutSig.prevHash,
    policyHash: receiptWithoutSig.policyHash,
    idempotencyKey: receiptWithoutSig.idempotencyKey,
    tool: receiptWithoutSig.tool,
    argsHash: receiptWithoutSig.argsHash,
    costCents: receiptWithoutSig.costCents,
    verdict: receiptWithoutSig.verdict,
    rolledBack: receiptWithoutSig.rolledBack,
    violations: receiptWithoutSig.violations
  };
  if (receiptWithoutSig.roots !== undefined) {
    base.roots = receiptWithoutSig.roots;
  }
  return JSON.stringify(base);
}

function sleepSync(ms) {
  const sab = new SharedArrayBuffer(4);
  const ia = new Int32Array(sab);
  Atomics.wait(ia, 0, 0, ms);
}

function acquireLock(lockPath) {
  fs.mkdirSync(path.dirname(lockPath), { recursive: true });
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  while (true) {
    try {
      const fd = fs.openSync(lockPath, 'wx', 0o600);
      fs.writeSync(fd, `${process.pid}:${Date.now()}\n`);
      fs.closeSync(fd);
      return;
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
      try {
        const st = fs.statSync(lockPath);
        if (Date.now() - st.mtimeMs > LOCK_STALE_MS) {
          fs.unlinkSync(lockPath);
          continue;
        }
      } catch (_) {
        continue;
      }
      if (Date.now() > deadline) {
        throw new Error(`Timed out acquiring audit lock: ${lockPath}`);
      }
      sleepSync(8);
    }
  }
}

function releaseLock(lockPath) {
  try { fs.unlinkSync(lockPath); } catch (_) {}
}

class AuditChain {
  constructor({ dir, privateKeyPem = null, publicKeyPem = null } = {}) {
    this.dir = dir || null;
    this.logPath = dir ? path.join(dir, 'audit.jsonl') : null;
    this.lockPath = dir ? path.join(dir, 'audit.lock') : null;
    if (privateKeyPem && publicKeyPem) {
      this.privateKeyPem = privateKeyPem;
      this.publicKeyPem = publicKeyPem;
    } else {
      const kp = generateEd25519Keypair();
      this.privateKeyPem = kp.privateKey;
      this.publicKeyPem = kp.publicKey;
    }
    this.receipts = [];
    this.corruptLines = [];
    this._loadExisting();
  }

  _loadExisting() {
    this.receipts = [];
    this.corruptLines = [];
    if (!this.logPath || !fs.existsSync(this.logPath)) return;
    const lines = fs.readFileSync(this.logPath, 'utf8').split('\n').filter(Boolean);
    for (let i = 0; i < lines.length; i++) {
      try {
        this.receipts.push(JSON.parse(lines[i]));
      } catch (err) {
        this.corruptLines.push({ line: i + 1, error: err.message });
      }
    }
  }

  append({ policyHash, idempotencyKey, tool, args, costCents, verdict, rolledBack = false, violations = [], roots = undefined , sync = false }) {
    const doAppend = () => {
      // Re-sync tail from disk under lock so concurrent processes never fork seq/prevHash
      if (this.logPath) this._loadExisting();
      const prev = this.receipts.length > 0 ? this.receipts[this.receipts.length - 1] : null;
      let argsHash;
      try {
        argsHash = sha256Hex(JSON.stringify(args || {}));
      } catch (_) {
        argsHash = sha256Hex('[unserializable]');
      }
      const body = {
        seq: prev ? prev.seq + 1 : 1,
        ts: new Date().toISOString(),
        prevHash: prev ? prev.entryHash : GENESIS_HASH,
        policyHash,
        idempotencyKey: String(idempotencyKey || ''),
        tool: String(tool || ''),
        argsHash,
        costCents: Number.isInteger(costCents) ? costCents : 0,
        verdict: String(verdict),
        rolledBack: Boolean(rolledBack),
        violations: violations.map(v => v.code || String(v))
      };
      if (roots !== undefined) body.roots = roots;
      const payloadStr = canonicalPayload(body);
      const entryHash = sha256Hex(payloadStr);
      const signature = crypto.sign(null, Buffer.from(entryHash, 'utf8'), this.privateKeyPem).toString('base64');
      const receipt = { ...body, entryHash, signature };

      this.receipts.push(receipt);
      if (this.logPath) {
        fs.mkdirSync(path.dirname(this.logPath), { recursive: true });
        const line = JSON.stringify(receipt) + '\n';
        if (sync) {
          const fd = fs.openSync(this.logPath, 'a', 0o600);
          try {
            fs.writeSync(fd, line, null, 'utf8');
            fs.fsyncSync(fd);
          } finally {
            fs.closeSync(fd);
          }
        } else {
          fs.appendFileSync(this.logPath, line, 'utf8');
        }
      }
      return receipt;
    };

    if (!this.lockPath) return doAppend();
    acquireLock(this.lockPath);
    try {
      return doAppend();
    } finally {
      releaseLock(this.lockPath);
    }
  }

  static verify(receipts, publicKeyPem, options = {}) {
    const { allowEmpty = false, corruptLines = [], expectHead = null } = options;
    if (!Array.isArray(receipts)) return { ok: false, error: 'Receipts must be an array.' };
    if (Array.isArray(corruptLines) && corruptLines.length > 0) {
      return {
        ok: false,
        count: receipts.length,
        corruptLines,
        error: `Corrupt or truncated JSONL lines detected (${corruptLines.length} line(s)).`
      };
    }
    if (receipts.length === 0 && !allowEmpty) {
      return {
        ok: false,
        count: 0,
        headHash: GENESIS_HASH,
        error: 'Audit ledger is empty (pass --allow-empty to accept an empty log).'
      };
    }
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < receipts.length; i++) {
      const r = receipts[i];
      if (r.seq !== i + 1) return { ok: false, brokenAt: i + 1, error: `Sequence gap at #${i + 1}.` };
      if (r.prevHash !== expectedPrev) return { ok: false, brokenAt: r.seq, error: `Hash chain broken at seq #${r.seq}.` };
      const recomputed = sha256Hex(canonicalPayload(r));
      if (recomputed !== r.entryHash) return { ok: false, brokenAt: r.seq, error: `Payload tampering detected at seq #${r.seq}.` };
      const sigOk = crypto.verify(null, Buffer.from(r.entryHash, 'utf8'), publicKeyPem, Buffer.from(r.signature, 'base64'));
      if (!sigOk) return { ok: false, brokenAt: r.seq, error: `Invalid Ed25519 signature at seq #${r.seq}.` };
      expectedPrev = r.entryHash;
    }
    if (expectHead && expectedPrev !== expectHead) {
      return {
        ok: false,
        count: receipts.length,
        headHash: expectedPrev,
        expectedHead: expectHead,
        error: `Head hash mismatch: expected ${expectHead}, got ${expectedPrev} (possible truncation or ledger replacement).`
      };
    }
    return { ok: true, count: receipts.length, headHash: expectedPrev };
  }
}

module.exports = { AuditChain, generateEd25519Keypair, GENESIS_HASH };
