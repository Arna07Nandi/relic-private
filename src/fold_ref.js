'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { estimateTokens, detectLanguage } = require('./context_fold');

const FOLD_RULE_VERSION = 'fold-ref-v2.0';
const MAX_FOLD_INPUT_BYTES = 2 * 1024 * 1024;

function sha256Hex(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
}

function makeHandle(rawSubtree) {
  return sha256Hex(rawSubtree).slice(0, 12);
}

function verifyJsSyntax(code) {
  if (/^\s*(?:import|export)\s+/m.test(code)) return true;
  try {
    new vm.Script(code, { filename: 'relic_fold_ref_verify.js' });
    return true;
  } catch (_) {
    return false;
  }
}

/**
 * Ingress-Only Content-Addressed Brace Folder (JS/TS/Go/Rust/Java/C/C++/C#).
 * Replaces foldable function/method bodies with `{ /* @fold:<sha256_12> L<start>-L<end> (<n> lines) *\/ }`
 * and returns a map of handle -> rawSubtree for tail-appended lazy unfolding (`relic_unfold`).
 */
function foldBraceWithRefs(code, { language = 'javascript', filename = '', focusSymbols = [], minFoldLines = 6 } = {}) {
  const src = String(code || '');
  const len = src.length;
  const lineStarts = [0];
  for (let i = 0; i < len; i++) {
    if (src[i] === '\n') lineStarts.push(i + 1);
  }
  function lineOf(idx) {
    let lo = 0, hi = lineStarts.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (lineStarts[mid] <= idx) lo = mid + 1;
      else hi = mid - 1;
    }
    return hi + 1;
  }

  const stack = [];
  const candidates = [];
  const tplDepthStack = [];
  let i = 0;
  let state = 'NORMAL';

  while (i < len) {
    const ch = src[i];
    const next = src[i + 1];

    if (state === 'LINE_COMMENT') { if (ch === '\n') state = 'NORMAL'; i++; continue; }
    if (state === 'BLOCK_COMMENT') { if (ch === '*' && next === '/') { state = 'NORMAL'; i += 2; } else i++; continue; }
    if (state === 'SQ') { if (ch === '\\') { i += 2; continue; } if (ch === '\'' || ch === '\n') state = 'NORMAL'; i++; continue; }
    if (state === 'DQ') { if (ch === '\\') { i += 2; continue; } if (ch === '"' || ch === '\n') state = 'NORMAL'; i++; continue; }
    if (state === 'TPL') {
      if (ch === '\\') { i += 2; continue; }
      if (ch === '`') { state = 'NORMAL'; i++; continue; }
      if (ch === '$' && next === '{') {
        tplDepthStack.push(stack.length);
        stack.push({ idx: i + 1, isTemplateExpr: true });
        state = 'NORMAL';
        i += 2;
        continue;
      }
      i++;
      continue;
    }

    if (ch === '/' && next === '/') { state = 'LINE_COMMENT'; i += 2; continue; }
    if (ch === '/' && next === '*') { state = 'BLOCK_COMMENT'; i += 2; continue; }
    if (ch === '\'') { state = 'SQ'; i++; continue; }
    if (ch === '"') { state = 'DQ'; i++; continue; }
    if (ch === '`') { state = 'TPL'; i++; continue; }

    if (ch === '/' && (language === 'javascript' || language === 'typescript')) {
      let p = i - 1;
      while (p >= 0 && /\s/.test(src[p])) p--;
      const prev = p >= 0 ? src[p] : '';
      if (!prev || '=(:,[!&|?;{}~+-*%^<>'.includes(prev)) {
        let j = i + 1;
        let inClass = false;
        let closed = false;
        while (j < len && src[j] !== '\n') {
          if (src[j] === '\\') { j += 2; continue; }
          if (src[j] === '[') inClass = true;
          else if (src[j] === ']') inClass = false;
          else if (src[j] === '/' && !inClass) { closed = true; j++; break; }
          j++;
        }
        if (closed) {
          while (j < len && /[a-z]/i.test(src[j])) j++;
          i = j;
          continue;
        }
      }
    }

    if (ch === '{') {
      const header = src.slice(Math.max(0, i - 160), i);
      stack.push({ idx: i, depth: stack.length, header, isTemplateExpr: false });
      i++;
      continue;
    }

    if (ch === '}') {
      const top = stack.pop();
      if (top) {
        if (top.isTemplateExpr) {
          tplDepthStack.pop();
          state = 'TPL';
        } else {
          const h = top.header.trimEnd();
          const isClassHeader = /\b(?:class|interface|struct|enum|namespace)\s+[A-Za-z_]\w*[^{;]*$/.test(h);
          const isControlFlow = /(?:^|[;{}])\s*(?:else\s+)?(?:if|for|while|switch|catch|with)\s*\([^{;]*$/.test(h);
          const isFuncHeader =
            /\)\s*(?::\s*[\w<>\[\]|&?,\s.]+)?\s*$/.test(h) ||
            /=>\s*$/.test(h) ||
            /\bfunction\b[^{;]*$/.test(h);

          if (!isClassHeader && !isControlFlow && isFuncHeader && (top.depth === 0 || top.depth === 1)) {
            const startLine = lineOf(top.idx);
            const endLine = lineOf(i);
            if (endLine - startLine + 1 >= minFoldLines) {
              candidates.push({ openIdx: top.idx, closeIdx: i, startLine, endLine });
            }
          }
        }
      }
      i++;
      continue;
    }
    i++;
  }

  const focus = (focusSymbols || []).map((s) => String(s).trim()).filter(Boolean);
  candidates.sort((a, b) => a.openIdx - b.openIdx);

  const selected = [];
  let lastClose = -1;
  for (const c of candidates) {
    if (c.openIdx <= lastClose) continue;
    const blockText = src.slice(Math.max(0, c.openIdx - 120), c.closeIdx + 1);
    if (focus.some((sym) => blockText.includes(sym))) {
      lastClose = Math.max(lastClose, c.closeIdx);
      continue;
    }
    selected.push(c);
    lastClose = c.closeIdx;
  }

  if (selected.length === 0) {
    return { content: src, foldedBlocks: 0, refs: [], validSyntax: true, fellBack: false };
  }

  let out = '';
  let cursor = 0;
  const refs = [];
  for (const c of selected) {
    out += src.slice(cursor, c.openIdx);
    const rawSubtree = src.slice(c.openIdx, c.closeIdx + 1);
    const handle = makeHandle(rawSubtree);
    const lineCount = c.endLine - c.startLine + 1;
    out += `{ /* @fold:${handle} L${c.startLine}-L${c.endLine} (${lineCount} lines) */ }`;
    refs.push({
      handle,
      rawHash: sha256Hex(rawSubtree),
      rawSubtree,
      language,
      filename,
      startLine: c.startLine,
      endLine: c.endLine,
      foldRuleVersion: FOLD_RULE_VERSION
    });
    cursor = c.closeIdx + 1;
  }
  out += src.slice(cursor);

  if (language === 'javascript') {
    const rawValid = verifyJsSyntax(src);
    const foldedValid = verifyJsSyntax(out);
    if (rawValid && !foldedValid) {
      return { content: src, foldedBlocks: 0, refs: [], validSyntax: true, fellBack: true };
    }
  }

  return { content: out, foldedBlocks: selected.length, refs, validSyntax: true, fellBack: false };
}

/**
 * Ingress-Only Content-Addressed Python Folder.
 */
function foldPythonWithRefs(code, { filename = '', focusSymbols = [], minFoldLines = 6 } = {}) {
  const lines = String(code || '').split(/\r?\n/);
  const focus = (focusSymbols || []).map((s) => String(s).trim()).filter(Boolean);

  const inTriple = new Array(lines.length).fill(false);
  let tripleDelim = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    inTriple[i] = Boolean(tripleDelim);
    let pos = 0;
    while (pos < line.length) {
      if (!tripleDelim) {
        const ch = line[pos];
        if (ch === '#') break;
        const tri = line.slice(pos, pos + 3);
        if (tri === '"""' || tri === "'''") { tripleDelim = tri; pos += 3; continue; }
        if (ch === '\'' || ch === '"') {
          pos++;
          while (pos < line.length) {
            if (line[pos] === '\\') { pos += 2; continue; }
            if (line[pos] === ch) { pos++; break; }
            pos++;
          }
          continue;
        }
      } else {
        if (line[pos] === '\\') { pos += 2; continue; }
        if (line.slice(pos, pos + 3) === tripleDelim) { tripleDelim = null; pos += 3; continue; }
      }
      pos++;
    }
  }

  const out = [];
  const refs = [];
  let foldedBlocks = 0;
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const defMatch = !inTriple[i] && line.match(/^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/);
    if (!defMatch) { out.push(line); i++; continue; }

    const baseIndent = defMatch[1].length;
    const funcName = defMatch[2];
    let sigEnd = i;
    while (sigEnd < lines.length && !/:\s*(?:#.*)?$/.test(lines[sigEnd])) sigEnd++;
    if (sigEnd >= lines.length) { out.push(line); i++; continue; }

    let bodyEnd = sigEnd + 1;
    let bodyIndentStr = null;
    while (bodyEnd < lines.length) {
      const bl = lines[bodyEnd];
      const trimmed = bl.trim();
      if (trimmed === '' || inTriple[bodyEnd]) { bodyEnd++; continue; }
      const ind = bl.match(/^(\s*)/)[1];
      if (ind.length <= baseIndent) break;
      if (bodyIndentStr === null) bodyIndentStr = ind;
      bodyEnd++;
    }

    let actualEnd = bodyEnd - 1;
    while (actualEnd > sigEnd && lines[actualEnd].trim() === '') actualEnd--;

    const bodyLineCount = actualEnd - sigEnd;
    const blockSlice = lines.slice(i, actualEnd + 1).join('\n');
    const isFocused = focus.some((sym) => funcName === sym || blockSlice.includes(sym));

    if (bodyLineCount >= minFoldLines && !isFocused && bodyIndentStr) {
      const rawSubtree = lines.slice(sigEnd + 1, actualEnd + 1).join('\n');
      const handle = makeHandle(rawSubtree);
      for (let s = i; s <= sigEnd; s++) out.push(lines[s]);
      out.push(`${bodyIndentStr}pass  # @fold:${handle} L${sigEnd + 2}-L${actualEnd + 1} (${bodyLineCount} lines)`);
      refs.push({
        handle,
        rawHash: sha256Hex(rawSubtree),
        rawSubtree,
        language: 'python',
        filename,
        startLine: sigEnd + 2,
        endLine: actualEnd + 1,
        foldRuleVersion: FOLD_RULE_VERSION
      });
      foldedBlocks++;
      i = actualEnd + 1;
    } else {
      out.push(line);
      i++;
    }
  }

  return { content: out.join('\n'), foldedBlocks, refs, validSyntax: true, fellBack: false };
}

/**
 * Ingress-Only Content-Addressed JSON Folder.
 */
function foldJsonWithRefs(text, { filename = '', maxArrayItems = 5, maxStringLen = 400 } = {}) {
  let parsed;
  try { parsed = JSON.parse(text); } catch (_) {
    return { content: text, foldedBlocks: 0, refs: [], validSyntax: false, fellBack: true };
  }

  let foldedBlocks = 0;
  const refs = [];
  function walk(node, depth = 0) {
    if (depth > 10 || node === null || node === undefined) return node;
    if (typeof node === 'string') {
      if (node.length > maxStringLen) {
        const handle = makeHandle(node);
        foldedBlocks++;
        refs.push({ handle, rawHash: sha256Hex(node), rawSubtree: node, language: 'json', filename, startLine: 0, endLine: 0, foldRuleVersion: FOLD_RULE_VERSION });
        return `${node.slice(0, maxStringLen)}... [@fold:${handle} ${node.length - maxStringLen} chars]`;
      }
      return node;
    }
    if (Array.isArray(node)) {
      if (node.length > maxArrayItems) {
        const headCount = Math.max(1, Math.ceil(maxArrayItems * 0.6));
        const tailCount = Math.max(1, maxArrayItems - headCount);
        const omittedSlice = node.slice(headCount, node.length - tailCount);
        const rawSubtree = JSON.stringify(omittedSlice, null, 2);
        const handle = makeHandle(rawSubtree);
        foldedBlocks++;
        refs.push({ handle, rawHash: sha256Hex(rawSubtree), rawSubtree, language: 'json', filename, startLine: headCount, endLine: node.length - tailCount - 1, foldRuleVersion: FOLD_RULE_VERSION });
        return [
          ...node.slice(0, headCount).map((x) => walk(x, depth + 1)),
          { __relic_fold_ref__: handle, omittedItems: omittedSlice.length, totalItems: node.length },
          ...node.slice(node.length - tailCount).map((x) => walk(x, depth + 1))
        ];
      }
      return node.map((x) => walk(x, depth + 1));
    }
    if (typeof node === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(node)) out[k] = walk(v, depth + 1);
      return out;
    }
    return node;
  }

  const content = JSON.stringify(walk(parsed, 0), null, 2);
  return { content, foldedBlocks, refs, validSyntax: true, fellBack: false };
}

/**
 * Pure deterministic FOLD_REF transform returning content + handles + H_raw / H_fold.
 */
function foldContentWithRefs(text, options = {}) {
  const t0 = process.hrtime.bigint();
  const raw = String(text || '');
  const rawBytes = Buffer.byteLength(raw, 'utf8');
  const rawHash = sha256Hex(raw);
  const rawTokensEst = estimateTokens(raw);
  const {
    filename = '',
    language = null,
    focusSymbols = [],
    minBytes = 600,
    minFoldLines = 6,
    maxArrayItems = 5,
    maxStringLen = 400
  } = options;

  const lang = language || detectLanguage(filename, raw);
  if (rawBytes < minBytes || rawBytes > MAX_FOLD_INPUT_BYTES) {
    const latencyMs = Number(process.hrtime.bigint() - t0) / 1e6;
    return {
      folded: false,
      content: raw,
      language: lang,
      rawBytes,
      foldedBytes: rawBytes,
      rawTokensEst,
      foldedTokensEst: rawTokensEst,
      tokensSaved: 0,
      savingsPct: 0,
      foldedBlocks: 0,
      refs: [],
      rawHash,
      foldedHash: rawHash,
      foldRuleVersion: FOLD_RULE_VERSION,
      latencyMs: Number(latencyMs.toFixed(3)),
      validSyntax: true,
      fellBack: false
    };
  }

  let res;
  try {
    if (lang === 'json') res = foldJsonWithRefs(raw, { filename, maxArrayItems, maxStringLen });
    else if (lang === 'python') res = foldPythonWithRefs(raw, { filename, focusSymbols, minFoldLines });
    else if (['javascript', 'typescript', 'go', 'rust', 'java', 'c', 'cpp', 'csharp'].includes(lang)) {
      res = foldBraceWithRefs(raw, { language: lang, filename, focusSymbols, minFoldLines });
    } else {
      res = { content: raw, foldedBlocks: 0, refs: [], validSyntax: true, fellBack: false };
    }
  } catch (_) {
    res = { content: raw, foldedBlocks: 0, refs: [], validSyntax: true, fellBack: true };
  }

  const foldedBytes = Buffer.byteLength(res.content, 'utf8');
  const useFolded = !res.fellBack && res.foldedBlocks > 0 && foldedBytes < rawBytes;
  const finalContent = useFolded ? res.content : raw;
  const finalBytes = useFolded ? foldedBytes : rawBytes;
  const foldedTokensEst = useFolded ? estimateTokens(finalContent) : rawTokensEst;
  const tokensSaved = Math.max(0, rawTokensEst - foldedTokensEst);
  const savingsPct = rawTokensEst > 0 ? Number(((tokensSaved / rawTokensEst) * 100).toFixed(1)) : 0;
  const latencyMs = Number(process.hrtime.bigint() - t0) / 1e6;

  return {
    folded: useFolded,
    content: finalContent,
    language: lang,
    rawBytes,
    foldedBytes: finalBytes,
    rawTokensEst,
    foldedTokensEst,
    tokensSaved,
    savingsPct,
    foldedBlocks: useFolded ? res.foldedBlocks : 0,
    refs: useFolded ? res.refs : [],
    rawHash,
    foldedHash: sha256Hex(finalContent),
    foldRuleVersion: FOLD_RULE_VERSION,
    latencyMs: Number(latencyMs.toFixed(3)),
    validSyntax: res.validSyntax,
    fellBack: res.fellBack
  };
}

/**
 * Local zero-dependency content-addressed store for FOLD_REF handles.
 * Enables tail-appended lazy unfolding (`relic_unfold`) without mutating prompt prefixes.
 */
class FoldRefStore {
  constructor({ dir = null, maxEntries = 2000 } = {}) {
    this.dir = dir;
    this.maxEntries = Math.max(10, Number(maxEntries) || 2000);
    this.storePath = dir ? path.join(dir, 'fold_store.jsonl') : null;
    this.map = new Map();
    this._load();
  }

  _setBounded(handle, entry) {
    if (this.map.has(handle)) this.map.delete(handle);
    this.map.set(handle, entry);
    while (this.map.size > this.maxEntries) {
      const oldest = this.map.keys().next().value;
      this.map.delete(oldest);
    }
  }

  _load() {
    if (!this.storePath || !fs.existsSync(this.storePath)) return;
    const lines = fs.readFileSync(this.storePath, 'utf8').split(/\r?\n/).filter(Boolean);
    for (const line of lines) {
      try {
        const entry = JSON.parse(line);
        if (entry && entry.handle && typeof entry.rawSubtree === 'string') {
          this._setBounded(entry.handle, entry);
        }
      } catch (_) {}
    }
  }

  foldAndStore(text, options = {}) {
    const result = foldContentWithRefs(text, options);
    if (result.folded && result.refs.length > 0) {
      let toAppend = '';
      for (const ref of result.refs) {
        if (!this.map.has(ref.handle)) {
          this._setBounded(ref.handle, ref);
          toAppend += JSON.stringify(ref) + '\n';
        }
      }
      if (toAppend && this.storePath) {
        fs.mkdirSync(path.dirname(this.storePath), { recursive: true });
        fs.appendFileSync(this.storePath, toAppend, 'utf8');
      }
    }
    return result;
  }

  unfold(handle) {
    const clean = String(handle || '').replace(/^@fold:/, '').trim();
    if (!clean) return { ok: false, error: 'Missing fold handle.' };
    if (!this.map.has(clean) && this.storePath) this._load();
    const entry = this.map.get(clean);
    if (!entry) return { ok: false, error: `Unknown fold handle "${clean}".` };
    // Verify integrity of stored subtree against its content hash
    const actualHash = sha256Hex(entry.rawSubtree);
    if (actualHash !== entry.rawHash) {
      return { ok: false, error: `Integrity mismatch on fold handle "${clean}".` };
    }
    return {
      ok: true,
      handle: entry.handle,
      rawHash: entry.rawHash,
      filename: entry.filename,
      language: entry.language,
      startLine: entry.startLine,
      endLine: entry.endLine,
      rawSubtree: entry.rawSubtree
    };
  }
}

/**
 * Offline deterministic equivalence verifier:
 * Given unmodified raw text and a receipt's (rawHash, foldedHash, foldRuleVersion),
 * recomputes foldContentWithRefs(raw) and proves exact byte-level equivalence.
 */
function verifyFoldEquivalence({ rawText, expectedRawHash, expectedFoldedHash, expectedRuleVersion = FOLD_RULE_VERSION, options = {} }) {
  const actualRawHash = sha256Hex(rawText);
  if (actualRawHash !== expectedRawHash) {
    return { ok: false, reason: 'RAW_HASH_MISMATCH', actualRawHash, expectedRawHash };
  }
  const recomputed = foldContentWithRefs(rawText, options);
  if (expectedRuleVersion && recomputed.foldRuleVersion !== expectedRuleVersion) {
    return { ok: false, reason: 'RULE_VERSION_MISMATCH', actualRuleVersion: recomputed.foldRuleVersion, expectedRuleVersion };
  }
  if (recomputed.foldedHash !== expectedFoldedHash) {
    return { ok: false, reason: 'FOLDED_HASH_MISMATCH', actualFoldedHash: recomputed.foldedHash, expectedFoldedHash };
  }
  return {
    ok: true,
    rawHash: actualRawHash,
    foldedHash: recomputed.foldedHash,
    foldRuleVersion: recomputed.foldRuleVersion,
    foldedBlocks: recomputed.foldedBlocks
  };
}

module.exports = {
  FOLD_RULE_VERSION,
  FoldRefStore,
  foldContentWithRefs,
  verifyFoldEquivalence,
  sha256Hex
};
