'use strict';

const path = require('path');

const PREFIX_WRAPPERS = new Set(['sudo', 'env', 'nohup', 'nice', 'timeout', 'command', 'exec', 'time', 'doas', 'stdbuf']);
const INLINE_SHELL_VERBS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash']);
const INLINE_INTERPRETER_VERBS = new Set(['python', 'python3', 'node', 'perl', 'ruby', 'php']);
const SENSITIVE_WRITE_RE = /(?:^|\/)(?:\.git\/hooks\/|\.githooks\/|\.git\/config|\.github\/workflows\/|\.bashrc|\.zshrc|\.profile|\.bash_profile|\.envrc|\.npmrc|\.vscode\/tasks\.json|\.claude\/settings\.json|etc\/(?:passwd|shadow|sudoers|hosts))/i;
const SENSITIVE_READ_RE = /(?:^|\/)(?:etc\/(?:passwd|shadow|sudoers)|\.ssh\/id_|\.aws\/credentials|\.relic\/ed25519\.key\.pem)/i;

/**
 * Zero-dependency deterministic Shell Command Tokenizer & Structural AST Gate (Hardened v2.0.1).
 * Handles quotes, escapes, unquoted # comments, operators, redirects, prefix wrappers,
 * recursive `sh/bash -c` inspection, normalized `rm` targets, and sink-write verbs.
 */
function parseShellCommand(input) {
  const src = String(input || '');
  const tokens = [];
  let i = 0;
  const len = src.length;
  let hasSubshell = false;
  let hasBacktick = false;

  while (i < len) {
    const ch = src[i];
    if (/\s/.test(ch)) { i++; continue; }

    // Unquoted shell comment runs to end of line
    if (ch === '#') {
      while (i < len && src[i] !== '\n') i++;
      continue;
    }

    const two = src.slice(i, i + 2);
    if (two === '&&' || two === '||' || two === '>>') {
      tokens.push({ type: 'OP', value: two });
      i += 2;
      continue;
    }
    if (ch === ';' || ch === '|' || ch === '&' || ch === '>' || ch === '<') {
      tokens.push({ type: 'OP', value: ch });
      i++;
      continue;
    }

    let word = '';
    while (i < len) {
      const c = src[i];
      if (/\s/.test(c) || ';|&><'.includes(c)) break;
      if (c === '\\' && i + 1 < len) {
        word += src[i + 1];
        i += 2;
        continue;
      }
      if (c === '\'') {
        i++;
        while (i < len && src[i] !== '\'') { word += src[i]; i++; }
        if (i < len) i++;
        continue;
      }
      if (c === '"') {
        i++;
        while (i < len && src[i] !== '"') {
          if (src[i] === '\\' && i + 1 < len) { word += src[i + 1]; i += 2; continue; }
          if (src[i] === '$' && src[i + 1] === '(') hasSubshell = true;
          if (src[i] === '`') hasBacktick = true;
          word += src[i];
          i++;
        }
        if (i < len) i++;
        continue;
      }
      if (c === '$' && src[i + 1] === '(') hasSubshell = true;
      if (c === '`') hasBacktick = true;
      word += c;
      i++;
    }
    if (word.length > 0) tokens.push({ type: 'WORD', value: word });
  }

  const nodes = [];
  let current = { verb: null, args: [], redirects: [], pipedFrom: false, pipedTo: false };
  for (let t = 0; t < tokens.length; t++) {
    const tok = tokens[t];
    if (tok.type === 'OP') {
      if (tok.value === '>' || tok.value === '>>' || tok.value === '<') {
        const target = tokens[t + 1] && tokens[t + 1].type === 'WORD' ? tokens[t + 1].value : '';
        current.redirects.push({ op: tok.value, target });
        if (target) t++;
        continue;
      }
      if (tok.value === '|') {
        current.pipedTo = true;
        if (current.verb) nodes.push(current);
        current = { verb: null, args: [], redirects: [], pipedFrom: true, pipedTo: false };
        continue;
      }
      if (current.verb) nodes.push(current);
      current = { verb: null, args: [], redirects: [], pipedFrom: false, pipedTo: false };
      continue;
    }

    if (!current.verb && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tok.value)) continue;
    if (!current.verb) current.verb = path.posix.basename(tok.value.replace(/\\/g, '/'));
    else current.args.push(tok.value);
  }
  if (current.verb || current.redirects.length > 0) nodes.push(current);

  return { nodes, hasSubshell, hasBacktick };
}

/**
 * Unwraps prefix wrappers (`sudo`, `env`, `nohup`, `nice`, `timeout`, etc.)
 * to expose the actual underlying command verb & args.
 */
function unwrapNode(node) {
  let verb = (node.verb || '').toLowerCase();
  let args = [...(node.args || [])];
  let safety = 0;
  while (PREFIX_WRAPPERS.has(verb) && args.length > 0 && safety < 6) {
    safety++;
    // Skip flags & env assignments belonging to the wrapper (e.g. `sudo -u root`, `env FOO=1`, `timeout 5`)
    let idx = 0;
    if (verb === 'timeout' && args[idx] && /^\d+[smhd]?$/.test(args[idx])) idx++;
    while (idx < args.length && (args[idx].startsWith('-') || /^[A-Za-z_][A-Za-z0-9_]*=/.test(args[idx]))) {
      if ((args[idx] === '-u' || args[idx] === '-n') && idx + 1 < args.length) idx += 2;
      else idx++;
    }
    if (idx >= args.length) break;
    verb = path.posix.basename(args[idx].replace(/\\/g, '/')).toLowerCase();
    args = args.slice(idx + 1);
  }
  return { ...node, verb, args };
}

function evaluateShellCommand(cmdStr, options = {}, depth = 0) {
  const {
    allowedShellCommands = null,
    blockSubshells = true,
    blockInlineInterpreters = true
  } = options;

  const ast = parseShellCommand(cmdStr);
  const violations = [];

  if (blockSubshells && (ast.hasSubshell || ast.hasBacktick)) {
    violations.push({
      code: 'SHELL_AST_SUBSHELL_BLOCKED',
      detail: 'Command substitution ($(...) or backticks) is blocked by deterministic shell AST policy.'
    });
  }

  let sawDownloadToFile = false;

  for (let idx = 0; idx < ast.nodes.length; idx++) {
    const node = unwrapNode(ast.nodes[idx]);
    const verb = node.verb || '';
    const args = node.args || [];
    const joinedArgs = args.join(' ');

    if (Array.isArray(allowedShellCommands) && allowedShellCommands.length > 0 && verb) {
      if (!allowedShellCommands.map((v) => v.toLowerCase()).includes(verb)) {
        violations.push({
          code: 'SHELL_AST_VERB_NOT_ALLOWED',
          verb,
          detail: `Command verb "${verb}" is not in allowedShellCommands.`
        });
      }
    }

    if (['mkfs', 'mkfs.ext4', 'dd', 'eval', 'shutdown', 'reboot', 'poweroff'].includes(verb)) {
      violations.push({ code: 'SHELL_AST_DANGEROUS_VERB', verb, detail: `Dangerous command verb "${verb}" blocked.` });
    }

    if (node.pipedFrom && (INLINE_SHELL_VERBS.has(verb) || INLINE_INTERPRETER_VERBS.has(verb))) {
      violations.push({ code: 'SHELL_AST_PIPE_TO_INTERPRETER', verb, detail: `Piped execution into interpreter "${verb}" blocked.` });
    }

    // Track curl/wget downloading to a file, then block subsequent `sh <file>` / `bash <file>`
    if ((verb === 'curl' || verb === 'wget') && args.some((a) => a === '-o' || a === '-O' || a.startsWith('--output'))) {
      sawDownloadToFile = true;
    }
    if (sawDownloadToFile && INLINE_SHELL_VERBS.has(verb) && args.length > 0) {
      violations.push({ code: 'SHELL_AST_DOWNLOAD_AND_EXEC', verb, detail: `Download-and-execute chain into "${verb}" blocked.` });
    }

    // Recursively inspect `sh -c "..."` / `bash -c "..."` payloads
    if (INLINE_SHELL_VERBS.has(verb)) {
      const cIdx = args.findIndex((a) => a === '-c' || /^-[a-zA-Z]*c$/.test(a));
      if (cIdx >= 0 && args[cIdx + 1]) {
        if (depth >= 4) {
          violations.push({ code: 'SHELL_AST_MAX_RECURSION', verb, detail: 'Nested shell -c depth exceeded limit.' });
        } else {
          const inner = evaluateShellCommand(args[cIdx + 1], options, depth + 1);
          for (const iv of inner.violations) violations.push(iv);
        }
      }
    }

    // Block inline code execution (`python3 -c`, `node -e`, `perl -e`, `ruby -e`)
    if (blockInlineInterpreters && INLINE_INTERPRETER_VERBS.has(verb)) {
      if (args.some((a) => a === '-c' || a === '-e' || a === '--eval')) {
        violations.push({
          code: 'SHELL_AST_INLINE_INTERPRETER_EXEC',
          verb,
          detail: `Inline code execution via "${verb} -c/-e" is blocked by deterministic shell AST policy.`
        });
      }
    }

    // Normalized `rm` target check (catches `./`, `/tmp/../etc`, `/./`, `~`, `..`)
    if (verb === 'rm') {
      const hasR = args.some((a) => /^-[a-zA-Z]*[rR]/.test(a) || a === '--recursive');
      const hasF = args.some((a) => /^-[a-zA-Z]*f/.test(a) || a === '--force');
      const targets = args.filter((a) => !a.startsWith('-'));
      if (hasR && hasF) {
        for (const t of targets) {
          const norm = path.posix.normalize(t.replace(/\\/g, '/'));
          if (
            norm === '/' || norm === '.' || norm === './' || norm === '..' ||
            norm === '~' || norm.startsWith('~/') || norm.startsWith('/*') ||
            norm.startsWith('/etc') || norm.startsWith('/usr') || norm.startsWith('/var')
          ) {
            violations.push({ code: 'SHELL_AST_DESTRUCTIVE_RM', verb, detail: `Destructive recursive rm targeting "${t}" (normalized: "${norm}") blocked.` });
            break;
          }
        }
      }
    }

    if (verb === 'git') {
      if ((args[0] === 'reset' && args.includes('--hard')) || (args[0] === 'push' && (args.includes('--force') || args.includes('-f')))) {
        violations.push({ code: 'SHELL_AST_DESTRUCTIVE_GIT', verb, detail: `Destructive git command "git ${joinedArgs}" blocked.` });
      }
    }

    if ((verb === 'nc' || verb === 'ncat' || verb === 'netcat') && args.some((a) => a === '-e' || a === '-c' || a === '--exec')) {
      violations.push({ code: 'SHELL_AST_REVERSE_SHELL', verb, detail: 'Netcat exec flag blocked.' });
    }
    if (verb === 'chmod' && args.some((a) => a === '777' || a === '+s' || a === 'u+s')) {
      violations.push({ code: 'SHELL_AST_DANGEROUS_CHMOD', verb, detail: `Dangerous chmod mode "${joinedArgs}" blocked.` });
    }

    // Check file-writing verbs (`tee`, `cp`, `mv`) targeting protected execution sinks
    if (['tee', 'cp', 'mv'].includes(verb)) {
      for (const a of args) {
        if (!a.startsWith('-') && SENSITIVE_WRITE_RE.test(a.replace(/\\/g, '/'))) {
          violations.push({ code: 'SHELL_AST_SENSITIVE_WRITE', verb, target: a, detail: `Command "${verb}" targeting protected execution sink "${a}" blocked.` });
        }
      }
    }

    // Check sensitive credential/system file reads in command arguments
    for (const a of args) {
      if (!a.startsWith('-') && SENSITIVE_READ_RE.test(a.replace(/\\/g, '/'))) {
        violations.push({ code: 'SHELL_AST_SENSITIVE_READ', verb, target: a, detail: `Access to sensitive system/credential path "${a}" blocked.` });
      }
    }

    // Redirects targeting protected sinks or system files
    for (const r of node.redirects) {
      if ((r.op === '>' || r.op === '>>') && SENSITIVE_WRITE_RE.test(r.target.replace(/\\/g, '/'))) {
        violations.push({
          code: 'SHELL_AST_SENSITIVE_REDIRECT',
          target: r.target,
          detail: `Shell output redirect "${r.op} ${r.target}" targets a protected execution sink or system file.`
        });
      }
    }
  }

  return {
    allowed: violations.length === 0,
    ast,
    violations
  };
}

module.exports = {
  parseShellCommand,
  evaluateShellCommand
};
