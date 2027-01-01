'use strict';

const { DEFAULT_POLICY, evaluatePolicy } = require('./policy');
const { AuditChain } = require('./receipts');

const DEFAULT_IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000; // 24h retry window
const DEFAULT_LEASE_MS = 5 * 60 * 1000; // 5m intent lease

class RelicFirewall {
  constructor({
    policy = DEFAULT_POLICY,
    auditChain = null,
    maxIdempotencyEntries = 50000,
    idempotencyTtlMs = DEFAULT_IDEMPOTENCY_TTL_MS,
    leaseMs = DEFAULT_LEASE_MS,
    fsyncOnWriteAhead = true
  } = {}) {
    this.policy = policy;
    this.audit = auditChain || new AuditChain();
    this.idempotencyStore = new Map(); // scopedKey -> { result, expiresAt }
    this.unknownTransactions = new Map(); // scopedKey -> { tool, idempotencyKey, reservedCents, ts, receipt }
    this.inFlight = new Map();
    this.maxIdempotencyEntries = Math.max(1, Number(maxIdempotencyEntries) || 50000);
    this.idempotencyTtlMs = Math.max(1, Number(idempotencyTtlMs) || DEFAULT_IDEMPOTENCY_TTL_MS);
    this.leaseMs = Math.max(100, Number(leaseMs) || DEFAULT_LEASE_MS);
    this.fsyncOnWriteAhead = Boolean(fsyncOnWriteAhead);
    this.spendDateUtc = new Date().toISOString().slice(0, 10);
    this.spentTodayCents = 0;
    this.reservedSpendCents = 0;
    this._hydrateFromAuditChain();
  }

  _scopedKey(tool, idempotencyKey) {
    return `${String(tool || '')}::${String(idempotencyKey || '')}`;
  }

  _hydrateFromAuditChain() {
    const todayUtc = new Date().toISOString().slice(0, 10);
    const nowMs = Date.now();
    const pendingReserved = new Map(); // scopedKey -> { receipt, costCents, isToday }

    for (const r of this.audit.receipts) {
      const isToday = typeof r.ts === 'string' && r.ts.slice(0, 10) === todayUtc;
      const cost = Number.isInteger(r.costCents) ? r.costCents : 0;
      const scopedKey = r.idempotencyKey && r.tool ? this._scopedKey(r.tool, r.idempotencyKey) : null;
      const tsMs = Date.parse(r.ts || '') || nowMs;
      const expiresAt = tsMs + this.idempotencyTtlMs;

      if (r.verdict === 'RESERVED' && scopedKey) {
        pendingReserved.set(scopedKey, { receipt: r, costCents: cost, isToday });
        continue;
      }

      if (r.verdict === 'ALLOWED' || r.verdict === 'RECONCILED_SETTLED') {
        if (scopedKey) pendingReserved.delete(scopedKey);
        if (isToday) this.spentTodayCents += cost;
        if (scopedKey && expiresAt > nowMs) {
          this.idempotencyStore.set(scopedKey, {
            expiresAt,
            result: {
              ok: true,
              verdict: r.verdict,
              output: { hydratedFromAudit: true },
              spentTodayCents: this.spentTodayCents,
              remainingDailyCents: Math.max(0, this.policy.maxDailySpendCents - this.spentTodayCents),
              receipt: r,
              replayed: true
            }
          });
        }
        continue;
      }

      if (r.verdict === 'ROLLED_BACK' || r.verdict === 'RECONCILED_FAILED') {
        if (scopedKey) pendingReserved.delete(scopedKey);
      }
    }

    // Any RESERVED intent with no subsequent settlement crashed in-flight -> mark UNKNOWN
    // Preserve its reserved spend so post-crash spend is NEVER undercounted, and never auto-retry.
    for (const [scopedKey, entry] of pendingReserved.entries()) {
      if (entry.isToday) {
        this.spentTodayCents += entry.costCents;
      }
      this.unknownTransactions.set(scopedKey, {
        tool: entry.receipt.tool,
        idempotencyKey: entry.receipt.idempotencyKey,
        reservedCents: entry.costCents,
        ts: entry.receipt.ts,
        receipt: entry.receipt
      });
    }
  }

  _rolloverDayIfNeeded(nowIso = new Date().toISOString()) {
    const today = nowIso.slice(0, 10);
    if (today !== this.spendDateUtc) {
      this.spendDateUtc = today;
      this.spentTodayCents = 0;
    }
  }

  _evictExpiredIdempotency(nowMs = Date.now()) {
    let evicted = 0;
    for (const [k, entry] of this.idempotencyStore.entries()) {
      if (nowMs >= entry.expiresAt) {
        this.idempotencyStore.delete(k);
        evicted++;
      }
    }
    return evicted;
  }

  _hasIdempotencyCapacity(nowMs = Date.now()) {
    if (this.idempotencyStore.size < this.maxIdempotencyEntries) return true;
    this._evictExpiredIdempotency(nowMs);
    return this.idempotencyStore.size < this.maxIdempotencyEntries;
  }

  _rememberIdempotency(scopedKey, result, nowMs = Date.now()) {
    this._evictExpiredIdempotency(nowMs);
    if (this.idempotencyStore.size >= this.maxIdempotencyEntries) {
      return false; // never silently evict an unexpired key inside its retry window
    }
    this.idempotencyStore.set(scopedKey, {
      result,
      expiresAt: nowMs + this.idempotencyTtlMs
    });
    return true;
  }

  /**
   * Explicitly reconciles a post-crash UNKNOWN transaction after operator/upstream check.
   */
  reconcile({ tool, idempotencyKey, outcome = 'SETTLED', actualCostCents = null, operatorNote = '' }) {
    const scopedKey = this._scopedKey(tool, idempotencyKey);
    const pending = this.unknownTransactions.get(scopedKey);
    if (!pending) {
      return { ok: false, error: `No UNKNOWN transaction found for ${scopedKey}.` };
    }
    const isSettled = String(outcome).toUpperCase() === 'SETTLED';
    const finalCost = isSettled
      ? (Number.isInteger(actualCostCents) && actualCostCents >= 0 ? actualCostCents : pending.reservedCents)
      : 0;

    // Adjust today's spend from reservedCents -> finalCost
    const todayUtc = new Date().toISOString().slice(0, 10);
    if (typeof pending.ts === 'string' && pending.ts.slice(0, 10) === todayUtc) {
      this.spentTodayCents = Math.max(0, this.spentTodayCents - pending.reservedCents + finalCost);
    }

    const verdict = isSettled ? 'RECONCILED_SETTLED' : 'RECONCILED_FAILED';
    const receipt = this.audit.append({
      policyHash: 'reconcile_v1',
      idempotencyKey,
      tool,
      args: { outcome: verdict, reservedCents: pending.reservedCents, actualCostCents: finalCost, operatorNote },
      costCents: finalCost,
      verdict,
      rolledBack: !isSettled,
      violations: [],
      sync: this.fsyncOnWriteAhead
    });

    this.unknownTransactions.delete(scopedKey);
    if (isSettled) {
      this._rememberIdempotency(scopedKey, {
        ok: true,
        verdict,
        output: { reconciled: true },
        spentTodayCents: this.spentTodayCents,
        remainingDailyCents: Math.max(0, this.policy.maxDailySpendCents - this.spentTodayCents),
        receipt,
        replayed: true
      });
    }
    return { ok: true, verdict, finalCostCents: finalCost, spentTodayCents: this.spentTodayCents, receipt };
  }

  async execute({
    tool,
    args = {},
    costCents = 0,
    idempotencyKey,
    humanConfirmed = false,
    executor = null,
    snapshotFn = null,
    restoreFn = null,
    postVerifyFn = null,
    nowIso = null,
    writeAhead = false,
    _onBeforeSettle = null // internal hook for deterministic crash-window testing
  }) {
    const nowMs = nowIso ? Date.parse(nowIso) : Date.now();
    this._rolloverDayIfNeeded(nowIso || new Date(nowMs).toISOString());
    if (!idempotencyKey || typeof idempotencyKey !== 'string') {
      return { ok: false, code: 'MISSING_IDEMPOTENCY_KEY', error: 'Every guarded agent call requires an idempotencyKey.' };
    }
    const scopedKey = this._scopedKey(tool, idempotencyKey);

    // 1. Check post-crash UNKNOWN transactions first (never silently re-run!)
    if (this.unknownTransactions.has(scopedKey)) {
      const unk = this.unknownTransactions.get(scopedKey);
      return {
        ok: false,
        verdict: 'UNKNOWN',
        code: 'PENDING_RECONCILIATION',
        replayed: false,
        reservedCents: unk.reservedCents,
        spentTodayCents: this.spentTodayCents,
        remainingDailyCents: Math.max(0, this.policy.maxDailySpendCents - this.spentTodayCents),
        error: `Transaction "${idempotencyKey}" for "${tool}" crashed after dispatch and requires reconciliation before retry.`,
        reservedReceipt: unk.receipt
      };
    }

    // 2. Check active (non-expired) idempotency cache
    if (this.idempotencyStore.has(scopedKey)) {
      const cached = this.idempotencyStore.get(scopedKey);
      if (nowMs < cached.expiresAt) {
        return { ...cached.result, replayed: true };
      }
      this.idempotencyStore.delete(scopedKey);
    }

    // 3. Coalesce concurrent in-flight requests with the same key
    if (this.inFlight.has(scopedKey)) {
      const settled = await this.inFlight.get(scopedKey);
      return { ...settled, replayed: true };
    }

    // 4. TTL-gated capacity check: fail closed if all maxIdempotencyEntries are still unexpired
    if (!this._hasIdempotencyCapacity(nowMs)) {
      return {
        ok: false,
        verdict: 'BLOCKED',
        code: 'IDEMPOTENCY_CAPACITY_EXHAUSTED',
        error: `Idempotency store at capacity (${this.maxIdempotencyEntries}) with all keys still inside retry TTL (${this.idempotencyTtlMs}ms). Failing closed to prevent duplicate execution.`
      };
    }

    const check = evaluatePolicy({
      policy: this.policy,
      tool,
      args,
      costCents,
      spentTodayCents: this.spentTodayCents + this.reservedSpendCents,
      humanConfirmed
    });

    if (!check.allowed) {
      const needsConfirm = check.violations.length === 1 && check.violations[0].code === 'REQUIRE_HUMAN_CONFIRM';
      const verdict = needsConfirm ? 'REQUIRE_HUMAN_CONFIRM' : 'BLOCKED';
      const receipt = this.audit.append({
        policyHash: check.policyHash,
        idempotencyKey,
        tool,
        args,
        costCents,
        verdict,
        rolledBack: false,
        violations: check.violations
      });
      return {
        ok: false,
        verdict,
        riskScore: check.riskScore,
        violations: check.violations,
        receipt
      };
    }

    // 5. Reserve spend synchronously BEFORE any await, and write durable WAL RESERVED intent before upstream dispatch
    this.reservedSpendCents += costCents;
    const useWal = Boolean(writeAhead || (typeof executor === 'function' && this.audit && this.audit.logPath));
    const leaseExpiresAt = new Date(nowMs + this.leaseMs).toISOString();
    if (useWal) {
      this.audit.append({
        policyHash: check.policyHash,
        idempotencyKey,
        tool,
        args: { walPhase: 'RESERVED', reservedCents: costCents, leaseExpiresAt },
        costCents,
        verdict: 'RESERVED',
        rolledBack: false,
        violations: [],
        sync: this.fsyncOnWriteAhead
      });
    }

    const runPromise = (async () => {
      const snapshot = typeof snapshotFn === 'function' ? await snapshotFn() : null;
      let output = null;
      let rolledBack = false;
      try {
        output = typeof executor === 'function' ? await executor(args) : { dryRun: true, tool, args };
        const postOk = typeof postVerifyFn === 'function' ? await postVerifyFn(output) : true;
        if (!postOk) {
          if (typeof restoreFn === 'function' && snapshot !== null) {
            await restoreFn(snapshot);
            rolledBack = true;
          }
          const receipt = this.audit.append({
            policyHash: check.policyHash,
            idempotencyKey,
            tool,
            args,
            costCents: 0,
            verdict: 'ROLLED_BACK',
            rolledBack,
            violations: [{ code: 'POST_CONDITION_FAILED' }],
            sync: useWal && this.fsyncOnWriteAhead
          });
          return { ok: false, verdict: 'ROLLED_BACK', rolledBack, error: 'Post-condition invariant failed; rolled back.', receipt };
        }
      } catch (err) {
        if (typeof restoreFn === 'function' && snapshot !== null) {
          await restoreFn(snapshot);
          rolledBack = true;
        }
        const receipt = this.audit.append({
          policyHash: check.policyHash,
          idempotencyKey,
          tool,
          args,
          costCents: 0,
          verdict: 'ROLLED_BACK',
          rolledBack,
          violations: [{ code: 'EXECUTOR_EXCEPTION' }],
          sync: useWal && this.fsyncOnWriteAhead
        });
        return { ok: false, verdict: 'ROLLED_BACK', rolledBack, error: err.message, receipt };
      } finally {
        this.reservedSpendCents = Math.max(0, this.reservedSpendCents - costCents);
      }

      if (typeof _onBeforeSettle === 'function') {
        await _onBeforeSettle(output);
      }

      const finalCostCents = (output && Number.isInteger(output.actualCostCents) && output.actualCostCents >= 0)
        ? output.actualCostCents
        : costCents;

      this.spentTodayCents += finalCostCents;
      const receipt = this.audit.append({
        policyHash: check.policyHash,
        idempotencyKey,
        tool,
        args,
        costCents: finalCostCents,
        verdict: 'ALLOWED',
        rolledBack: false,
        violations: [],
        sync: useWal && this.fsyncOnWriteAhead
      });

      const result = {
        ok: true,
        verdict: 'ALLOWED',
        output,
        spentTodayCents: this.spentTodayCents,
        remainingDailyCents: Math.max(0, this.policy.maxDailySpendCents - this.spentTodayCents),
        receipt,
        replayed: false
      };
      this._rememberIdempotency(scopedKey, result, Date.now());
      return result;
    })();

    this.inFlight.set(scopedKey, runPromise);
    try {
      return await runPromise;
    } finally {
      this.inFlight.delete(scopedKey);
    }
  }
}

module.exports = { RelicFirewall, DEFAULT_IDEMPOTENCY_TTL_MS, DEFAULT_LEASE_MS };
