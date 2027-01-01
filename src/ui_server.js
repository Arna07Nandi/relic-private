'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const { AuditChain } = require('./receipts');

const ALLOWED_HOST_RE = /^(?:127\.0\.0\.1|localhost)(?::\d+)?$/i;
const ALLOWED_ORIGIN_RE = /^http:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?$/i;

function readReceiptsFromDisk(logPath) {
  if (!logPath || !fs.existsSync(logPath)) return { receipts: [], corruptLines: [] };
  const lines = fs.readFileSync(logPath, 'utf8').split('\n').filter(Boolean);
  const receipts = [];
  const corruptLines = [];
  for (let i = 0; i < lines.length; i++) {
    try {
      receipts.push(JSON.parse(lines[i]));
    } catch (err) {
      corruptLines.push({ line: i + 1, error: err.message });
    }
  }
  return { receipts, corruptLines };
}

function startUiServer({ relicDir, policy, publicKeyPem, uiHtmlPath, port = 4310, pollMs = 300 }) {
  const logPath = path.join(relicDir, 'audit.jsonl');
  const htmlPath = uiHtmlPath || path.join(__dirname, '..', 'ui', 'index.html');
  const sseClients = new Set();
  let lastCount = readReceiptsFromDisk(logPath).receipts.length;

  function buildState() {
    const { receipts, corruptLines } = readReceiptsFromDisk(logPath);
    const todayUtc = new Date().toISOString().slice(0, 10);
    let spentTodayCents = 0;
    for (const r of receipts) {
      if (r.verdict === 'ALLOWED' && typeof r.ts === 'string' && r.ts.slice(0, 10) === todayUtc) {
        spentTodayCents += Number.isInteger(r.costCents) ? r.costCents : 0;
      }
    }
    const verification = AuditChain.verify(receipts, publicKeyPem, { allowEmpty: true, corruptLines });
    return { policy, spentTodayCents, receipts, verification };
  }

  const poller = setInterval(() => {
    if (sseClients.size === 0) return;
    const { receipts, corruptLines } = readReceiptsFromDisk(logPath);
    if (receipts.length < lastCount) lastCount = 0;
    if (receipts.length > lastCount) {
      const fresh = receipts.slice(lastCount);
      lastCount = receipts.length;
      const verification = AuditChain.verify(receipts, publicKeyPem, { allowEmpty: true, corruptLines });
      for (const r of fresh) {
        const frame = `event: receipt\ndata: ${JSON.stringify({ receipt: r, verification })}\n\n`;
        for (const res of sseClients) {
          try { res.write(frame); } catch (_) { sseClients.delete(res); }
        }
      }
    }
  }, pollMs);
  if (typeof poller.unref === 'function') poller.unref();

  const server = http.createServer((req, res) => {
    const secHeaders = {
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Cache-Control': 'no-store',
      'Content-Security-Policy': "default-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://unpkg.com; connect-src 'self'; frame-ancestors 'none'"
    };

    // Strict DNS-rebinding & cross-origin defense (M-8)
    const hostHeader = String(req.headers.host || '');
    if (!ALLOWED_HOST_RE.test(hostHeader)) {
      res.writeHead(421, { 'Content-Type': 'application/json; charset=utf-8', ...secHeaders });
      return res.end(JSON.stringify({ ok: false, error: 'Misdirected Request: invalid Host header (localhost/127.0.0.1 only).' }));
    }
    const originHeader = req.headers.origin;
    if (originHeader && !ALLOWED_ORIGIN_RE.test(String(originHeader))) {
      res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8', ...secHeaders });
      return res.end(JSON.stringify({ ok: false, error: 'Forbidden: cross-origin requests are blocked.' }));
    }

    const url = new URL(req.url, `http://${hostHeader}`);

    if (req.method === 'GET' && url.pathname === '/') {
      if (fs.existsSync(htmlPath)) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', ...secHeaders });
        return res.end(fs.readFileSync(htmlPath));
      }
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', ...secHeaders });
      return res.end(JSON.stringify({ service: 'relic-ui', status: 'running' }));
    }

    if (req.method === 'GET' && url.pathname === '/api/state') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', ...secHeaders });
      return res.end(JSON.stringify(buildState()));
    }

    if (req.method === 'POST' && url.pathname === '/api/verify') {
      const { receipts, corruptLines } = readReceiptsFromDisk(logPath);
      const verification = AuditChain.verify(receipts, publicKeyPem, { allowEmpty: false, corruptLines });
      res.writeHead(verification.ok ? 200 : 409, { 'Content-Type': 'application/json; charset=utf-8', ...secHeaders });
      return res.end(JSON.stringify(verification));
    }

    if (req.method === 'GET' && url.pathname === '/api/stream') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive',
        'X-Content-Type-Options': 'nosniff'
      });
      res.write(`event: init\ndata: ${JSON.stringify(buildState())}\n\n`);
      sseClients.add(res);
      req.on('close', () => sseClients.delete(res));
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8', ...secHeaders });
    res.end(JSON.stringify({ ok: false, error: 'Not found' }));
  });

  server.on('close', () => {
    clearInterval(poller);
    for (const res of sseClients) {
      try { res.end(); } catch (_) {}
    }
    sseClients.clear();
  });

  return new Promise((resolve) => {
    server.listen(port, '127.0.0.1', () => {
      const actualPort = server.address().port;
      resolve({ server, port: actualPort, url: `http://127.0.0.1:${actualPort}` });
    });
  });
}

module.exports = { startUiServer };
