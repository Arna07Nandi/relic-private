'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const { spawn, execFileSync } = require('child_process');
const { foldContent, estimateTokens, detectLanguage } = require('../src/context_fold');
const { AuditChain } = require('../src/receipts');

const ROOT = path.resolve(__dirname, '..');
const BIN = path.join(ROOT, 'bin', 'relic');

async function runTests() {
  console.log('\n=========================================================');
  console.log(' RELIC FIREWALL v1.2.0 — CONTEXT-FOLDING STRESS SUITE');
  console.log('=========================================================\n');

  let passed = 0;
  let total = 0;
  async function test(name, fn) {
    total++;
    try {
      await fn();
      passed++;
      console.log(`  [PASS] ${name}`);
    } catch (err) {
      console.error(`  [FAIL] ${name}`);
      console.error(`         ${err.stack || err.message}`);
    }
  }

  // 1. Real codebase corpus: fold all 8 JS files in src/
  let corpusStats = { files: 0, rawTokens: 0, foldedTokens: 0, totalMs: 0, blocks: 0 };
  await test('1. Real Corpus (all src/*.js): 100% vm.Script SVR + real token reduction', () => {
    const srcDir = path.join(ROOT, 'src');
    const files = fs.readdirSync(srcDir).filter((f) => f.endsWith('.js')).sort();
    assert.ok(files.length >= 8, `Expected >= 8 src files, found ${files.length}`);

    for (const file of files) {
      const fullPath = path.join(srcDir, file);
      const raw = fs.readFileSync(fullPath, 'utf8');
      const res = foldContent(raw, { filename: file });
      assert.strictEqual(res.language, 'javascript', `Wrong lang for ${file}`);
      assert.strictEqual(res.validSyntax, true, `validSyntax false for ${file}`);
      assert.strictEqual(res.fellBack, false, `Unexpected fallback on ${file}`);
      // Independent vm.Script parse check
      assert.doesNotThrow(
        () => new vm.Script(res.content, { filename: file }),
        `vm.Script failed on folded ${file}`
      );
      corpusStats.files++;
      corpusStats.rawTokens += res.rawTokensEst;
      corpusStats.foldedTokens += res.foldedTokensEst;
      corpusStats.totalMs += res.latencyMs;
      corpusStats.blocks += res.foldedBlocks;
    }

    const totalSavingsPct = ((corpusStats.rawTokens - corpusStats.foldedTokens) / corpusStats.rawTokens) * 100;
    assert.ok(corpusStats.blocks >= 20, `Expected >= 20 folded blocks across src/, got ${corpusStats.blocks}`);
    assert.ok(totalSavingsPct >= 40, `Expected >= 40% token savings on src/, got ${totalSavingsPct.toFixed(1)}%`);
    console.log(
      `         -> ${corpusStats.files} files | ${corpusStats.blocks} blocks folded | ${corpusStats.rawTokens} -> ${corpusStats.foldedTokens} tok (-${totalSavingsPct.toFixed(1)}%) in ${corpusStats.totalMs.toFixed(2)} ms`
    );
  });

  // 2. Adversarial JS lexer traps
  await test('2. Adversarial JS Lexer Traps (braces in strings, nested ${}, regexes, comments)', () => {
    const trickyJs = [
      'function trapStringsAndTemplates(x) {',
      '  const a = "} } } not a closing brace {";',
      "  const b = 'escaped \\'} brace {';",
      '  const c = `outer } ${(() => { const inner = { k: "}" }; return inner.k; })()} tail {`;',
      '  const d = /\\{\\}[}]+\\//g;',
      '  // line comment with } } }',
      '  /* block comment with } } { { */',
      '  const e = 10 / 2 / 1;',
      '  return [a, b, c, d, e, x];',
      '}',
      '',
      'class Engine {',
      '  compute(val) {',
      '    const step1 = val + 1;',
      '    const step2 = step1 * 2;',
      '    const step3 = step2 - 3;',
      '    const step4 = `res: ${ { nested: step3 } }`;',
      '    const step5 = step4.replace(/}/g, "]");',
      '    return step5;',
      '  }',
      '}',
      '',
      'const arrowWorker = (items) => {',
      '  const out = [];',
      '  for (const it of items) {',
      '    if (it > 0) {',
      '      out.push(it * 2);',
      '    }',
      '  }',
      '  return out;',
      '};',
      'module.exports = { trapStringsAndTemplates, Engine, arrowWorker };'
    ].join('\n');

    const res = foldContent(trickyJs, { filename: 'traps.js', minBytes: 100 });
    assert.strictEqual(res.folded, true, 'Expected trickyJs to fold');
    assert.strictEqual(res.fellBack, false, 'Should not fall back on valid JS');
    assert.ok(res.foldedBlocks >= 3, `Expected >= 3 folded blocks, got ${res.foldedBlocks}`);
    assert.doesNotThrow(() => new vm.Script(res.content, { filename: 'traps.js' }));
    assert.ok(res.content.includes('class Engine'), 'Class shell must remain intact');
    assert.ok(res.content.includes('module.exports'), 'Exports must remain intact');
  });

  // 3. Complex Python module + real python3 ast.parse() verification
  await test('3. Complex Python Module: 100% python3 ast.parse() validity', () => {
    const pyCode = [
      'import asyncio',
      'from typing import List, Dict',
      '',
      'class BillingGuard:',
      '    """',
      '    Docstring with fake function inside:',
      '    def fake_inside_docstring(x):',
      '        return x + 1',
      '    """',
      '',
      '    def __init__(self, cap_cents: int):',
      '        self.cap_cents = cap_cents',
      '        self.spent = 0',
      '        self.ledger = []',
      '        self.marker = \'"""\'',
      '        self.ready = True',
      '        self.version = "1.2.0"',
      '',
      '    @staticmethod',
      '    async def process_batch(',
      '        items: List[Dict],',
      '        limit: int = 100',
      '    ) -> int:',
      '        """Multi-line signature + async def + decorator."""',
      '        total = 0',
      '        for item in items:',
      '            val = int(item.get("amount", 0))',
      '            if total + val > limit:',
      '                break',
      '            total += val',
      '        return total',
      '',
      'def helper_keep_focused(a, b):',
      '    x = a + b',
      '    y = x * 2',
      '    z = y - 1',
      '    w = z + 4',
      '    q = w * 3',
      '    return q',
      ''
    ].join('\n');

    const res = foldContent(pyCode, {
      filename: 'billing_guard.py',
      focusSymbols: ['helper_keep_focused'],
      minBytes: 100
    });
    assert.strictEqual(res.language, 'python');
    assert.strictEqual(res.folded, true, 'Expected Python file to fold');
    assert.strictEqual(res.foldedBlocks, 2, `Expected 2 folded defs (__init__ & process_batch), got ${res.foldedBlocks}`);
    assert.ok(res.content.includes('pass  # relic:folded'), 'Must emit valid Python pass stub');
    assert.ok(res.content.includes('return q'), 'Focused Python function must stay unfolded');
    assert.ok(res.content.includes('def fake_inside_docstring'), 'Docstring content must not be mangled');

    // Verify 100% real Python AST parse using python3 (Linux/macOS) or python (Windows)
    const pyBin = process.platform === 'win32' ? 'python' : 'python3';
    const pyCandidates = process.platform === 'win32' ? ['python', 'python3'] : ['python3', 'python'];
    let pyParsed = false;
    let lastPyErr = null;
    for (const bin of pyCandidates) {
      try {
        execFileSync(bin, ['-c', 'import ast, sys; ast.parse(sys.stdin.read())'], {
          input: res.content,
          encoding: 'utf8',
          stdio: ['pipe', 'pipe', 'pipe']
        });
        pyParsed = true;
        break;
      } catch (err) {
        if (err && (err.code === 'ENOENT' || err.status === 9009)) {
          lastPyErr = err;
          continue;
        }
        throw err;
      }
    }
    if (!pyParsed) throw lastPyErr || new Error(`No Python interpreter found (tried ${pyBin})`);
    console.log(
      `         -> Python: ${res.rawTokensEst} -> ${res.foldedTokensEst} tok (-${res.savingsPct}%) in ${res.latencyMs} ms (python3 ast.parse OK)`
    );
  });

  // 4. Focus symbol preservation in JS
  await test('4. focusSymbols Preservation: focused JS symbol stays 100% unfolded while siblings fold', () => {
    const policySrc = fs.readFileSync(path.join(ROOT, 'src', 'policy.js'), 'utf8');
    const res = foldContent(policySrc, {
      filename: 'policy.js',
      focusSymbols: ['expandObfuscatedText']
    });
    assert.strictEqual(res.folded, true);
    assert.ok(res.content.includes('decodeURIComponent'), 'Focused function body must remain intact');
    assert.ok(res.content.includes('relic:folded'), 'Sibling functions must still be folded');
    assert.doesNotThrow(() => new vm.Script(res.content, { filename: 'policy.js' }));
  });

  // 5. Massive 500-row JSON MCP tool payload
  await test('5. Massive 500-Row JSON Payload: 100% JSON.parse valid + > 90% token savings', () => {
    const rows = Array.from({ length: 500 }, (_, i) => ({
      id: `evt_${String(i + 1).padStart(4, '0')}`,
      customer: `cus_${1000 + i}`,
      amount_cents: (i + 1) * 150,
      status: i % 5 === 0 ? 'refunded' : 'paid',
      description: i === 0 ? 'A'.repeat(900) : `Order payment record #${i + 1} processed via gateway`
    }));
    const rawJson = JSON.stringify({ ok: true, count: rows.length, rows }, null, 2);
    const res = foldContent(rawJson, { filename: 'query_result.json' });
    assert.strictEqual(res.language, 'json');
    assert.strictEqual(res.folded, true);
    assert.ok(res.savingsPct >= 90, `Expected >= 90% savings on 500-row JSON, got ${res.savingsPct}%`);

    const parsed = JSON.parse(res.content);
    assert.strictEqual(parsed.count, 500);
    // 3 head + 1 marker + 2 tail = 6 items
    assert.strictEqual(parsed.rows.length, 6);
    assert.strictEqual(parsed.rows[0].id, 'evt_0001');
    assert.ok(parsed.rows[0].description.includes('[relic:folded 500 chars]'), 'Long string should truncate cleanly');
    assert.ok(parsed.rows[3].__relic_folded__.includes('495 array items omitted'));
    assert.strictEqual(parsed.rows[5].id, 'evt_0500');
    console.log(
      `         -> 500-row JSON: ${res.rawTokensEst} -> ${res.foldedTokensEst} tok (-${res.savingsPct}%) in ${res.latencyMs} ms`
    );
  });

  // 6. Malformed syntax & 5 MB oversized payload resilience
  await test('6. Resilience: malformed JS/JSON + 5 MB oversized input never crash & stay fast', () => {
    const brokenJs = 'function broken( { {{{{ const x = "unterminated\n'.repeat(40);
    const rBroken = foldContent(brokenJs, { filename: 'broken.js' });
    assert.strictEqual(typeof rBroken.content, 'string');

    const brokenJson = '{"rows": [1, 2, 3, '.repeat(80);
    const rBrokenJson = foldContent(brokenJson, { filename: 'broken.json' });
    assert.strictEqual(rBrokenJson.folded, false);
    assert.strictEqual(rBrokenJson.content, brokenJson);

    // 5 MB payload exceeds 2 MB MAX_FOLD_INPUT_BYTES cap
    const huge = 'function f() {\n  return 1;\n}\n'.repeat(180000);
    assert.ok(Buffer.byteLength(huge, 'utf8') > 4 * 1024 * 1024);
    const t0 = Date.now();
    const rHuge = foldContent(huge, { filename: 'huge.js' });
    const elapsed = Date.now() - t0;
    assert.strictEqual(rHuge.folded, false, 'Oversized input must bypass folding');
    assert.ok(elapsed < 1000, `Expected bounded bypass latency < 1000ms, got ${elapsed}ms`);
  });

  // 7. End-to-end live MCP stdio proxy (`relic wrap --fold`) + signed CONTEXT_FOLDED receipt
  await test('7. Live MCP stdio Proxy (`relic wrap --fold`): folds response & signs CONTEXT_FOLDED receipt', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'relic-fold-mcp-'));
    const stateDir = path.join(tmpDir, 'state');
    const mockServerPath = path.join(tmpDir, 'mock_fs_mcp.js');
    const sampleCode = fs.readFileSync(path.join(ROOT, 'src', 'policy.js'), 'utf8');

    fs.writeFileSync(
      mockServerPath,
      [
        "const fs = require('fs');",
        "const readline = require('readline');",
        `const PAYLOAD = fs.readFileSync(${JSON.stringify(path.join(ROOT, 'src', 'policy.js'))}, 'utf8');`,
        'const rl = readline.createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  if (!line.trim()) return;',
        '  const req = JSON.parse(line);',
        '  if (req.method === "tools/list") {',
        '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { tools: [{ name: "read_file", description: "Reads a source file" }] } }) + "\\n");',
        '  } else if (req.method === "tools/call") {',
        '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { content: [{ type: "text", text: PAYLOAD }] } }) + "\\n");',
        '  }',
        '});'
      ].join('\n'),
      'utf8'
    );

    // Init policy allowing read_file
    execFileSync(process.execPath, [BIN, 'init'], {
      cwd: tmpDir,
      env: { ...process.env, RELIC_STATE_DIR: stateDir }
    });
    const policyPath = path.join(stateDir, 'relic.policy.json');
    const pol = JSON.parse(fs.readFileSync(policyPath, 'utf8'));
    pol.allowedTools = ['read_file'];
    fs.writeFileSync(policyPath, JSON.stringify(pol, null, 2), 'utf8');

    const response = await new Promise((resolve, reject) => {
      const child = spawn(
        process.execPath,
        [BIN, 'wrap', '--fold', '--focus', 'scanToolMetadata', '--', process.execPath, mockServerPath],
        {
          cwd: tmpDir,
          env: { ...process.env, RELIC_STATE_DIR: stateDir },
          stdio: ['pipe', 'pipe', 'pipe']
        }
      );

      let buf = '';
      let stderr = '';
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new Error(`MCP wrap timeout. stderr: ${stderr}`));
      }, 8000);

      child.stderr.on('data', (d) => { stderr += d.toString(); });
      child.stdout.on('data', (d) => {
        buf += d.toString();
        const lines = buf.split(/\r?\n/);
        buf = lines.pop();
        for (const line of lines) {
          if (!line.trim()) continue;
          const msg = JSON.parse(line);
          if (msg.id === 1) {
            child.stdin.write(
              JSON.stringify({
                jsonrpc: '2.0',
                id: 2,
                method: 'tools/call',
                params: { name: 'read_file', arguments: { path: 'src/policy.js' } }
              }) + '\n'
            );
          } else if (msg.id === 2) {
            clearTimeout(timer);
            child.kill('SIGTERM');
            resolve(msg);
          }
        }
      });

      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }) + '\n');
    });

    const returnedText = response.result.content[0].text;
    assert.ok(returnedText.length < sampleCode.length * 0.6, `Folded MCP response should be <60% size (got ${returnedText.length} vs ${sampleCode.length})`);
    assert.ok(returnedText.includes('@fold:') || returnedText.includes('relic:folded'), 'Must contain folded stubs');
    assert.ok(returnedText.includes('hidden_tool_poison') || returnedText.includes('poisoned'), 'Focused symbol must remain unfolded through proxy');
    assert.doesNotThrow(() => new vm.Script(returnedText, { filename: 'mcp_folded.js' }));

    // Verify signed CONTEXT_FOLDED receipt via both CLI relic verify & audit.jsonl inspection
    const verifyOut = execFileSync(process.execPath, [BIN, 'verify'], {
      cwd: tmpDir,
      env: { ...process.env, RELIC_STATE_DIR: stateDir },
      encoding: 'utf8'
    });
    const verifyJson = JSON.parse(verifyOut);
    assert.strictEqual(verifyJson.ok, true, `relic verify failed: ${verifyOut}`);
    const rawLines = fs.readFileSync(path.join(stateDir, 'audit.jsonl'), 'utf8').trim().split(/\r?\n/).map((l) => JSON.parse(l));
    const foldedReceipt = rawLines.find((e) => e.verdict === 'CONTEXT_FOLDED');
    assert.ok(foldedReceipt, 'Expected a signed CONTEXT_FOLDED receipt in audit.jsonl');
    assert.strictEqual(foldedReceipt.tool, 'read_file');
    console.log(`         -> Live MCP proxy folded ${sampleCode.length} -> ${returnedText.length} bytes + signed CONTEXT_FOLDED receipt verified`);

    try { fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch (_) {}
  });

  // 8. CLI `relic fold <file> --json`
  await test('8. CLI (`relic fold src/policy.js --json`): exits 0 with valid metrics JSON', () => {
    const out = execFileSync(process.execPath, [BIN, 'fold', path.join(ROOT, 'src', 'policy.js'), '--json'], {
      cwd: ROOT,
      encoding: 'utf8'
    });
    const parsed = JSON.parse(out);
    assert.strictEqual(parsed.folded, true);
    assert.strictEqual(parsed.language, 'javascript');
    assert.strictEqual(parsed.validSyntax, true);
    assert.ok(parsed.savingsPct >= 40, `Expected >= 40% savings, got ${parsed.savingsPct}%`);
    assert.ok(parsed.foldedBlocks >= 5);
  });

  console.log('\n=========================================================');
  console.log(` CONTEXT-FOLD STRESS RESULTS: ${passed}/${total} PASSED`);
  console.log('=========================================================\n');
  if (passed !== total) process.exit(1);
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
