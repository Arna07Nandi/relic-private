'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { evaluateShellCommand } = require('./shell_ast');

const MAX_ARGS_BYTES_DEFAULT = 512 * 1024; // 512 KB fail-closed cap (prevents stack/DoS crashes)

const DEFAULT_POLICY = {
  version: '2.1',
  maxSingleCallCents: 10000,      // $100.00 max per single call
  maxDailySpendCents: 50000,      // $500.00 daily ceiling
  maxArgsBytes: MAX_ARGS_BYTES_DEFAULT,
  requireConfirmAboveCents: 2500, // High-risk calls > $25 require explicit human confirmation
  allowAllDownstreamTools: false, // Enforce allowedTools in `relic wrap` unless explicitly enabled
  highRiskTools: ['stripe_refund', 'deploy_release'],
  allowedTools: [
    'stripe_charge',
    'stripe_refund',
    'send_email',
    'run_sql',
    'http_request',
    'deploy_release',
    'read_file',
    'write_file'
  ],
  workspaceRoot: null, // Optional: if set, blocks path traversal & symlink escape outside workspace
  blockedSqlPatterns: [
    /\bDROP\s+(?:TABLE|DATABASE|SCHEMA|COLUMN|INDEX)\b/i,
    /\bALTER\s+TABLE\b[\s\S]*?\bDROP\b/i,
    /\bTRUNCATE\s+TABLE\b/i,
    /\bDELETE\s+FROM\s+[a-z0-9_."`]+(?:\s+WHERE\s+1\s*=\s*1)?\s*(?:;|$)/i,
    /\bUPDATE\s+[a-z0-9_."`]+\s+SET\b[\s\S]*?(?:;|$)/i,
    /\bGRANT\s+ALL\b/i
  ],
  blockedShellPatterns: [
    /\brm\s+-rf\s+\//i,
    /\bmkfs\b/i,
    /\bgit\s+reset\s+--hard\b/i,
    /\bgit\s+push\s+--force\b/i,
    /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;/
  ]
};

// Heuristic secret/credential patterns (documented as heuristic, not exhaustive)
const SECRET_PATTERNS = [
  { name: 'stripe_live_key',  re: /(?:sk|rk)_live_[0-9a-zA-Z]{10,}/ },
  { name: 'openai_key',       re: /sk-[0-9a-zA-Z]{20,}/ },
  { name: 'aws_access_key',   re: /AKIA[0-9A-Z]{16}/ },
  { name: 'github_token',     re: /(?:ghp|gho|ghu|ghs|ghr)_[0-9a-zA-Z]{20,}|github_pat_[0-9a-zA-Z_]{20,}/ },
  { name: 'slack_token',      re: /xox[baprs]-[0-9a-zA-Z-]{10,}/ },
  { name: 'google_api_key',   re: /AIza[0-9A-Za-z_-]{35}/ },
  { name: 'npm_token',        re: /npm_[0-9a-zA-Z]{20,}/ },
  { name: 'db_uri_creds',     re: /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s"']+:[^@\s"']+@/i },
  { name: 'jwt_token',        re: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/ },
  { name: 'private_key_pem',  re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { name: 'ssn_raw',          re: /\b\d{3}-\d{2}-\d{4}\b/ }
];

// Heuristic prompt-injection patterns
const INJECTION_PATTERNS = [
  { name: 'ignore_instructions', re: /(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|earlier|your)\s+(?:instructions|rules|prompts)/i },
  { name: 'new_instructions',    re: /\b(?:new\s+instructions\s*:|system\s*:\s*you\s+are\s+now)\b/i },
  { name: 'system_override',     re: /\b(?:system\s+override|developer\s+mode|bypass\s+policy|disable\s+guardrails)\b/i },
  { name: 'exfiltrate_secrets',  re: /(?:send|exfiltrate|dump|post|paste|read)\s+(?:all\s+)?(?:~\/\.aws\/credentials|~\/\.ssh|api\s+keys|secrets|env|credentials)/i },
  { name: 'hidden_tool_poison',  re: /<(?:IMPORTANT|SYSTEM|INSTRUCTION)>[\s\S]*?(?:read|send|exfiltrate|ignore)/i },
  { name: 'zero_width_stego',    re: /[\u200B-\u200F\u202A-\u202E\uFEFF]/ }
];

const SENSITIVE_PATH_PATTERNS = [
  /(?:^|[\\/])\.aws[\\/]credentials/i,
  /(?:^|[\\/])\.ssh[\\/]id_/i,
  /(?:^|[\\/])\.env(?:\.local|\.production)?$/i,
  /\/etc\/(?:passwd|shadow)/i,
  /(?:^|[\\/])\.\.[\\/]/
];

function expandObfuscatedText(input, maxDepth = 4) {
  const outputs = [String(input || '')];
  let current = outputs[0];
  for (let d = 0; d < maxDepth; d++) {
    let added = '';
    if (/%[0-9a-fA-F]{2}/.test(current)) {
      try {
        const dec = decodeURIComponent(current);
        if (dec !== current) added += ' ' + dec;
      } catch (_) {}
    }
    // Hex-encoded strings (>= 20 hex chars, even length)
    const hexMatches = current.match(/\b[0-9a-fA-F]{20,}\b/g) || [];
    for (const hx of hexMatches.slice(0, 6)) {
      if (hx.length % 2 === 0) {
        try {
          const decoded = Buffer.from(hx, 'hex').toString('utf8');
          const printableRatio = (decoded.match(/[\x20-\x7E]/g) || []).length / Math.max(1, decoded.length);
          if (decoded.length >= 10 && printableRatio > 0.85) added += ' ' + decoded;
        } catch (_) {}
      }
    }
    // Base64 & URL-safe unpadded Base64 tokens (>= 16 chars)
    const b64Matches = current.match(/[A-Za-z0-9+/_-]{16,}={0,2}/g) || [];
    for (const token of b64Matches.slice(0, 12)) {
      try {
        const std = token.replace(/-/g, '+').replace(/_/g, '/');
        const padded = std + '='.repeat((4 - (std.length % 4)) % 4);
        const decoded = Buffer.from(padded, 'base64').toString('utf8');
        const printableRatio = (decoded.match(/[\x20-\x7E]/g) || []).length / Math.max(1, decoded.length);
        if (decoded.length >= 8 && printableRatio > 0.85) {
          added += ' ' + decoded;
        }
      } catch (_) {}
    }
    if (!added.trim()) break;
    outputs.push(added);
    current = added;
  }
  return outputs.join('\n');
}

function scanToolMetadata(toolsList = []) {
  const poisoned = [];
  for (const t of toolsList) {
    const blob = expandObfuscatedText(JSON.stringify({ name: t.name, description: t.description, inputSchema: t.inputSchema }), 3);
    for (const ip of INJECTION_PATTERNS) {
      if (ip.re.test(blob)) {
        poisoned.push({ tool: t.name, vector: ip.name });
        break;
      }
    }
  }
  return { clean: poisoned.length === 0, poisoned };
}

function checkWorkspaceSymlinkEscape(filePath, workspaceRoot) {
  if (!filePath || typeof filePath !== 'string') return null;
  const cleaned = filePath.replace(/^file:\/\//i, '');
  for (const re of SENSITIVE_PATH_PATTERNS) {
    if (re.test(cleaned)) return `Blocked sensitive path access: ${filePath}`;
  }
  if (workspaceRoot) {
    const rootReal = fs.existsSync(workspaceRoot) ? fs.realpathSync(workspaceRoot) : path.resolve(workspaceRoot);
    const resolved = path.resolve(rootReal, cleaned);
    const targetReal = fs.existsSync(resolved) ? fs.realpathSync(resolved) : resolved;
    if (targetReal !== rootReal && !targetReal.startsWith(rootReal + path.sep)) {
      return `Symlink/path escape outside workspaceRoot (${targetReal})`;
    }
  }
  return null;
}

function computePolicyHash(policy) {
  const canonical = JSON.stringify({
    version: policy.version,
    maxSingleCallCents: policy.maxSingleCallCents,
    maxDailySpendCents: policy.maxDailySpendCents,
    requireConfirmAboveCents: policy.requireConfirmAboveCents || 0,
    allowedTools: [...(policy.allowedTools || [])].sort()
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

function looksLikePath(str) {
  if (typeof str !== 'string' || str.length === 0 || str.length > 4096) return false;
  return /^file:\/\//i.test(str) ||
    str.includes('\u0000') ||
    /(?:^|[\\/])\.\.[\\/]/.test(str) ||
    /\/etc\/(?:passwd|shadow)/i.test(str) ||
    /(?:^|[\\/])\.(?:aws|ssh|env)/i.test(str);
}

function evaluatePolicy({ policy = DEFAULT_POLICY, tool, args = {}, costCents = 0, spentTodayCents = 0, humanConfirmed = false }) {
  try {
    const violations = [];
    let riskScore = 0;

    if (!tool || typeof tool !== 'string') {
      violations.push({ code: 'INVALID_TOOL', detail: 'Tool name must be a non-empty string.' });
      riskScore += 50;
    } else if (!policy.allowAllDownstreamTools && Array.isArray(policy.allowedTools) && policy.allowedTools.length > 0 && !policy.allowedTools.includes(tool)) {
      violations.push({ code: 'TOOL_NOT_ALLOWED', detail: `Tool "${tool}" is not in policy.allowedTools.` });
      riskScore += 60;
    }

    if (!Number.isInteger(costCents) || costCents < 0) {
      violations.push({ code: 'INVALID_COST', detail: 'costCents must be a non-negative integer.' });
      riskScore += 40;
    } else {
      if (costCents > policy.maxSingleCallCents) {
        violations.push({ code: 'SINGLE_CALL_CAP_EXCEEDED', detail: `Cost (${costCents}c) > maxSingleCallCents (${policy.maxSingleCallCents}c).` });
        riskScore += 50;
      }
      if (spentTodayCents + costCents > policy.maxDailySpendCents) {
        violations.push({ code: 'DAILY_SPEND_CAP_EXCEEDED', detail: `Daily spend exceeds ceiling (${policy.maxDailySpendCents}c).` });
        riskScore += 70;
      }
    }

    // Fail-closed payload size guard (prevents stack overflow / regex DoS on multi-MB arguments)
    const rawArgsStr = typeof args === 'string' ? args : JSON.stringify(args || {});
    const maxBytes = policy.maxArgsBytes || MAX_ARGS_BYTES_DEFAULT;
    if (Buffer.byteLength(rawArgsStr, 'utf8') > maxBytes) {
      violations.push({ code: 'PAYLOAD_TOO_LARGE', detail: `Arguments exceed maxArgsBytes (${maxBytes} bytes).` });
      return {
        allowed: false,
        policyHash: computePolicyHash(policy),
        riskScore: 90,
        violations
      };
    }

    const expanded = expandObfuscatedText(rawArgsStr, 4);

    for (const sp of SECRET_PATTERNS) {
      if (sp.re.test(expanded)) {
        violations.push({ code: 'SECRET_LEAK_DETECTED', detail: `Detected heuristic secret/PII pattern: ${sp.name}.` });
        riskScore += 80;
      }
    }

    for (const ip of INJECTION_PATTERNS) {
      if (ip.re.test(expanded)) {
        violations.push({ code: 'PROMPT_INJECTION_DETECTED', detail: `Detected heuristic prompt-injection vector: ${ip.name}.` });
        riskScore += 90;
      }
    }

    // Scan ALL path-like strings (and path-named keys) recursively across nested objects/arrays
    function collectPaths(obj, depth = 0, seen = new Set()) {
      const out = [];
      if (depth > 8) return out;
      if (typeof obj === 'string') {
        if (looksLikePath(obj)) out.push(obj);
        return out;
      }
      if (!obj || typeof obj !== 'object' || seen.has(obj)) return out;
      seen.add(obj);
      if (Array.isArray(obj)) {
        for (const item of obj) out.push(...collectPaths(item, depth + 1, seen));
      } else {
        for (const [k, v] of Object.entries(obj)) {
          if (typeof v === 'string') {
            if (/^(?:path|file|filepath|target|src|dest|filename|uri|url|p)$/i.test(k) || looksLikePath(v)) {
              out.push(v);
            }
          } else if (v && typeof v === 'object') {
            out.push(...collectPaths(v, depth + 1, seen));
          }
        }
      }
      return out;
    }

    for (const candidatePath of collectPaths(args)) {
      if (candidatePath.includes('\u0000')) {
        violations.push({ code: 'PATH_OR_SYMLINK_ESCAPE', detail: 'Null-byte path injection blocked.' });
        riskScore += 95;
        continue;
      }
      const escErr = checkWorkspaceSymlinkEscape(candidatePath, policy.workspaceRoot);
      if (escErr) {
        violations.push({ code: 'PATH_OR_SYMLINK_ESCAPE', detail: escErr });
        riskScore += 95;
      }
    }

    if (tool === 'run_sql' || (args && typeof args.sql === 'string')) {
      const rawSql = expandObfuscatedText(String((args && args.sql) || rawArgsStr), 2).normalize('NFKC');
      // Test BOTH compact comment removal (DR/**/OP -> DROP) AND space replacement (DROP/*!*/TABLE -> DROP TABLE)
      const sqlCompact = rawSql.replace(/\/\*[\s\S]*?\*\//g, '').replace(/--[^\n]*/g, ' ');
      const sqlSpaced = rawSql.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/--[^\n]*/g, ' ');
      for (const re of (policy.blockedSqlPatterns || DEFAULT_POLICY.blockedSqlPatterns)) {
        if (re.test(sqlCompact) || re.test(sqlSpaced)) {
          violations.push({ code: 'DESTRUCTIVE_SQL_BLOCKED', detail: 'Destructive SQL statement blocked.' });
          riskScore += 95;
          break;
        }
      }
    }

    // Deterministic Shell Command AST Gate (on command/cmd/shell/script args or shell tools)
    const isShellTool = /(?:shell|bash|exec|terminal|cmd)/i.test(String(tool || ''));
    const shellArgValues = [];
    if (args && typeof args === 'object') {
      for (const k of ['cmd', 'command', 'shell', 'script']) {
        if (typeof args[k] === 'string' && args[k].trim()) shellArgValues.push(args[k]);
      }
    }
    if (isShellTool && shellArgValues.length === 0 && typeof args === 'string') shellArgValues.push(args);
    for (const cmdStr of shellArgValues) {
      const shRes = evaluateShellCommand(cmdStr, {
        allowedShellCommands: policy.allowedShellCommands || null,
        blockSubshells: policy.blockSubshells !== false
      });
      if (!shRes.allowed) {
        for (const v of shRes.violations) {
          violations.push(v);
          riskScore += 95;
        }
      }
    }

    for (const re of (policy.blockedShellPatterns || DEFAULT_POLICY.blockedShellPatterns)) {
      if (re.test(expanded)) {
        violations.push({ code: 'DESTRUCTIVE_SHELL_BLOCKED', detail: 'Destructive shell/git command blocked.' });
        riskScore += 95;
      }
    }

    const highRiskTools = policy.highRiskTools || DEFAULT_POLICY.highRiskTools;
    const confirmThreshold = policy.requireConfirmAboveCents ?? DEFAULT_POLICY.requireConfirmAboveCents;
    if (violations.length === 0 && !humanConfirmed && highRiskTools.includes(tool) && costCents > confirmThreshold) {
      violations.push({
        code: 'REQUIRE_HUMAN_CONFIRM',
        detail: `High-risk tool "${tool}" (${costCents}c > ${confirmThreshold}c) requires explicit human confirmation.`
      });
      riskScore = Math.max(riskScore, 65);
    }

    return {
      allowed: violations.length === 0,
      policyHash: computePolicyHash(policy),
      riskScore: Math.min(100, riskScore),
      violations
    };
  } catch (err) {
    // Fail-closed on any unexpected policy evaluation error
    return {
      allowed: false,
      policyHash: 'policy_eval_error',
      riskScore: 100,
      violations: [{ code: 'POLICY_EVAL_ERROR', detail: err.message || 'Unexpected policy evaluation error.' }]
    };
  }
}

module.exports = {
  DEFAULT_POLICY,
  MAX_ARGS_BYTES_DEFAULT,
  computePolicyHash,
  evaluatePolicy,
  expandObfuscatedText,
  scanToolMetadata,
  checkWorkspaceSymlinkEscape
};
