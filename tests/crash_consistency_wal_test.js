'use strict';

const assert = require('assert');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { RelicFirewall } = require('../src/firewall');
const { AuditChain } = require('../src/receipts');

async function runTests() {
  console.log('\n=========================================================');
  console.log(' RELIC FIREWALL — CRASH-CONSISTENCY WAL & TTL EVICTION');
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

  // 1. Hostile kill -9 Test: SIGKILL after mock upstream returns 200 OK, BEFORE settled receipt append
  await test('1. Hostile kill -9 Crash Window: upstream called ONCE, spend preserved, retry lands in UNKNOWN', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'relic-kill9-'));
    const stateDir = path.join(tmpDir, 'state');
    const workerPath = path.join(tmpDir, 'crash_worker.js');

    // Start independent mock upstream HTTP server in parent process (survives child SIGKILL)
    let upstreamCalls = 0;
    const server = http.createServer((req, res) => {
      upstreamCalls++;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ charged: true, chargeId: `ch_${upstreamCalls}`, actualCostCents: 4500 }));
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;

    try {
      // Pre-create keypair so both Process 1 and Process 2 share the exact same AuditChain keys
      const initChain = new AuditChain({ dir: stateDir });
      fs.mkdirSync(stateDir, { recursive: true });
  fs.writeFileSync(path.join(stateDir, 'ed25519.key.pem'), initChain.privateKeyPem, 'utf8');
      fs.writeFileSync(path.join(stateDir, 'ed25519.pub.pem'), initChain.publicKeyPem, 'utf8');

      // Worker script: calls upstream HTTP server, then signals parent to SIGKILL it BEFORE settlement receipt appends
      fs.writeFileSync(workerPath, `
        const fs = require('fs');
        const http = require('http');
        const path = require('path');
        const { AuditChain } = require(${JSON.stringify(path.resolve(__dirname, '..', 'src', 'receipts.js'))});
        const { RelicFirewall } = require(${JSON.stringify(path.resolve(__dirname, '..', 'src', 'firewall.js'))});
        const stateDir = process.env.STATE_DIR;
        const port = Number(process.env.UPSTREAM_PORT);

        const chain = new AuditChain({
          dir: stateDir,
          privateKeyPem: fs.readFileSync(path.join(stateDir, 'ed25519.key.pem'), 'utf8'),
          publicKeyPem: fs.readFileSync(path.join(stateDir, 'ed25519.pub.pem'), 'utf8')
        });
        const fw = new RelicFirewall({ auditChain: chain });

        fw.execute({
          tool: 'stripe_charge',
          args: { customer: 'cus_kill9' },
          costCents: 4500,
          idempotencyKey: 'tx-kill9-001',
          executor: () => new Promise((resolve, reject) => {
            http.get('http://127.0.0.1:' + port + '/charge', (res) => {
              let body = '';
              res.on('data', (d) => body += d);
              res.on('end', () => resolve(JSON.parse(body)));
            }).on('error', reject);
          }),
          _onBeforeSettle: () => new Promise(() => {
            // Upstream succeeded; notify parent to inject SIGKILL before settlement receipt is written
            process.stdout.write('READY_FOR_KILL9\\n');
          })
        });
      `, 'utf8');

      // Spawn Process 1 and inject SIGKILL (kill -9) right after upstream returns 200 OK
      await new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [workerPath], {
          env: { ...process.env, STATE_DIR: stateDir, UPSTREAM_PORT: String(port) },
          stdio: ['ignore', 'pipe', 'pipe']
        });
        const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('Worker timeout')); }, 6000);
        child.stdout.on('data', (d) => {
          if (d.toString().includes('READY_FOR_KILL9')) {
            child.kill('SIGKILL'); // Hard kill -9!
          }
        });
        child.on('exit', () => {
          clearTimeout(timer);
          resolve();
        });
      });

      assert.strictEqual(upstreamCalls, 1, 'Upstream must have been called exactly once before SIGKILL');

      // Restart Process 2 (fresh AuditChain + RelicFirewall hydrated from disk)
      const chain2 = new AuditChain({
        dir: stateDir,
        privateKeyPem: fs.readFileSync(path.join(stateDir, 'ed25519.key.pem'), 'utf8'),
        publicKeyPem: fs.readFileSync(path.join(stateDir, 'ed25519.pub.pem'), 'utf8')
      });
      const verifyBefore = AuditChain.verify(chain2.receipts, chain2.publicKeyPem, { corruptLines: chain2.corruptLines });
      assert.strictEqual(verifyBefore.ok, true, 'WAL RESERVED receipt must form a valid Ed25519 chain after SIGKILL');

      const fw2 = new RelicFirewall({ auditChain: chain2 });
      // Assert 1: Spend is NOT undercounted after crash
      assert.strictEqual(fw2.spentTodayCents, 4500, 'Hydrated spend must include crashed RESERVED transaction');

      // Assert 2: Re-sending same idempotencyKey lands in UNKNOWN (pending reconciliation) and NEVER calls upstream again
      const retryRes = await fw2.execute({
        tool: 'stripe_charge',
        args: { customer: 'cus_kill9' },
        costCents: 4500,
        idempotencyKey: 'tx-kill9-001',
        executor: async () => {
          upstreamCalls++;
          return { charged: true };
        }
      });
      assert.strictEqual(retryRes.ok, false);
      assert.strictEqual(retryRes.verdict, 'UNKNOWN', 'Crashed transaction must return UNKNOWN');
      assert.strictEqual(retryRes.code, 'PENDING_RECONCILIATION');
      assert.strictEqual(upstreamCalls, 1, 'Upstream mock MUST still have been called only ONCE');

      // Assert 3: Operator reconciliation resolves UNKNOWN -> RECONCILED_SETTLED and preserves exact spend
      const rec = fw2.reconcile({ tool: 'stripe_charge', idempotencyKey: 'tx-kill9-001', outcome: 'SETTLED', actualCostCents: 4500 });
      assert.strictEqual(rec.ok, true);
      assert.strictEqual(rec.verdict, 'RECONCILED_SETTLED');
      assert.strictEqual(fw2.spentTodayCents, 4500);
      assert.strictEqual(fw2.unknownTransactions.size, 0);
    } finally {
      server.close();
      try { fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch (_) {}
    }
  });

  // 2. TTL-Gated Idempotency Eviction + Fail-Closed Backpressure
  await test('2. TTL-Gated Eviction: blocks unexpired eviction (fail-closed backpressure) & evicts cleanly after TTL', async () => {
    const fw = new RelicFirewall({ maxIdempotencyEntries: 3, idempotencyTtlMs: 80 });
    let execCount = 0;

    for (let i = 1; i <= 3; i++) {
      const r = await fw.execute({
        tool: 'stripe_charge',
        costCents: 100,
        idempotencyKey: `ttl-key-${i}`,
        executor: async () => { execCount++; return { ok: true }; }
      });
      assert.strictEqual(r.ok, true);
    }
    assert.strictEqual(execCount, 3);

    // Store is full (3/3) and all 3 keys are still inside 80ms retry TTL -> 4th NEW key must fail closed!
    const overflow = await fw.execute({
      tool: 'stripe_charge',
      costCents: 100,
      idempotencyKey: 'ttl-key-4',
      executor: async () => { execCount++; return { ok: true }; }
    });
    assert.strictEqual(overflow.ok, false);
    assert.strictEqual(overflow.code, 'IDEMPOTENCY_CAPACITY_EXHAUSTED');
    assert.strictEqual(execCount, 3, 'Overflow call must not execute upstream');

    // Original key 1 must STILL be protected from duplicate execution!
    const dup1 = await fw.execute({
      tool: 'stripe_charge',
      costCents: 100,
      idempotencyKey: 'ttl-key-1',
      executor: async () => { execCount++; return { ok: true }; }
    });
    assert.strictEqual(dup1.ok, true);
    assert.strictEqual(dup1.replayed, true);
    assert.strictEqual(execCount, 3, 'Key 1 inside retry TTL must still replay cleanly');

    // Wait past 80ms retry TTL -> expired entries evict cleanly and key 4 now succeeds
    await new Promise((r) => setTimeout(r, 110));
    const afterTtl = await fw.execute({
      tool: 'stripe_charge',
      costCents: 100,
      idempotencyKey: 'ttl-key-4',
      executor: async () => { execCount++; return { ok: true }; }
    });
    assert.strictEqual(afterTtl.ok, true);
    assert.strictEqual(execCount, 4);
  });

  console.log('\n=========================================================');
  console.log(` CRASH-CONSISTENCY WAL RESULTS: ${passed}/${total} PASSED`);
  console.log('=========================================================\n');
  if (passed !== total) process.exit(1);
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
