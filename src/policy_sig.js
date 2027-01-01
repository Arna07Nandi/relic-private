'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

function sha256Hex(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
}

function canonicalizeJson(obj) {
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return '[' + obj.map(canonicalizeJson).join(',') + ']';
  const keys = Object.keys(obj).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalizeJson(obj[k])).join(',') + '}';
}

function sigPayload(meta) {
  return JSON.stringify({
    version: meta.version,
    policySha256: meta.policySha256,
    signedAt: meta.signedAt,
    signer: meta.signer
  });
}

/**
 * Cryptographically signs a policy JSON file with the operator's Ed25519 private key.
 * Writes `<policyPath>.sig.json` so any unauthorized 1-byte edit to `relic.policy.json`
 * is detected at startup and fails closed.
 */
function signPolicyFile({ policyPath, privateKeyPem, signer = 'security-operator' }) {
  if (!fs.existsSync(policyPath)) {
    return { ok: false, error: `Policy file not found: ${policyPath}` };
  }
  const raw = fs.readFileSync(policyPath, 'utf8');
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    return { ok: false, error: `Invalid JSON in policy file: ${err.message}` };
  }

  const policySha256 = sha256Hex(canonicalizeJson(parsed));
  const meta = {
    version: '2.0',
    policySha256,
    signedAt: new Date().toISOString(),
    signer: String(signer)
  };
  const digest = sha256Hex(sigPayload(meta));
  const signature = crypto.sign(null, Buffer.from(digest, 'utf8'), privateKeyPem).toString('base64');
  const sigObj = { ...meta, signature };
  const sigPath = `${policyPath}.sig.json`;
  fs.writeFileSync(sigPath, JSON.stringify(sigObj, null, 2) + '\n', 'utf8');
  return { ok: true, sigPath, ...sigObj };
}

/**
 * Verifies `<policyPath>` against `<policyPath>.sig.json` and the operator's Ed25519 public key.
 */
function verifyPolicyFile({ policyPath, publicKeyPem }) {
  const sigPath = `${policyPath}.sig.json`;
  if (!fs.existsSync(policyPath)) {
    return { ok: false, code: 'POLICY_MISSING', error: `Policy file not found: ${policyPath}` };
  }
  if (!fs.existsSync(sigPath)) {
    return { ok: false, code: 'POLICY_UNSIGNED', error: `Missing policy signature file: ${sigPath} (run "relic policy sign").` };
  }

  let parsedPolicy;
  let sigObj;
  try {
    parsedPolicy = JSON.parse(fs.readFileSync(policyPath, 'utf8'));
    sigObj = JSON.parse(fs.readFileSync(sigPath, 'utf8'));
  } catch (err) {
    return { ok: false, code: 'POLICY_CORRUPT', error: `Failed to parse policy or signature: ${err.message}` };
  }

  const actualHash = sha256Hex(canonicalizeJson(parsedPolicy));
  if (actualHash !== sigObj.policySha256) {
    return {
      ok: false,
      code: 'POLICY_TAMPERED',
      actualHash,
      signedHash: sigObj.policySha256,
      error: 'Policy file has been modified since it was signed.'
    };
  }

  const digest = sha256Hex(sigPayload(sigObj));
  let validSig = false;
  try {
    validSig = crypto.verify(null, Buffer.from(digest, 'utf8'), publicKeyPem, Buffer.from(sigObj.signature, 'base64'));
  } catch (_) {
    validSig = false;
  }

  if (!validSig) {
    return { ok: false, code: 'POLICY_INVALID_SIGNATURE', error: 'Ed25519 signature verification failed on policy manifest.' };
  }

  return {
    ok: true,
    code: 'POLICY_SIGNATURE_VALID',
    policySha256: actualHash,
    signedAt: sigObj.signedAt,
    signer: sigObj.signer
  };
}

module.exports = {
  canonicalizeJson,
  signPolicyFile,
  verifyPolicyFile
};
