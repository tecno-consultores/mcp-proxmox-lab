// SPDX-License-Identifier: MIT
// Socketless non-root HTTP chaos proxy for Ground-Truth Labs (Rule Zero — 0 docker.sock).

import * as http from 'node:http';

export async function startSocketlessChaosProxy(targetHost, targetPort, initialRule = null) {
  let activeRule = initialRule;
  let requests = 0;
  let injectedFaults = 0;
  const pendingTimers = new Set();

  const server = http.createServer((req, res) => {
    requests += 1;
    const rule = activeRule;
    let aborted = false;

    const execute = () => {
      if (aborted || req.destroyed || res.destroyed || res.writableEnded) {
        return;
      }
      if (rule && rule.resetSocket) {
        injectedFaults += 1;
        req.socket.destroy();
        return;
      }
      if (rule && typeof rule.status === 'number') {
        injectedFaults += 1;
        const payload = rule.body ?? JSON.stringify({ error: 'chaos_injected', status: rule.status });
        if (!res.headersSent) {
          res.writeHead(rule.status, {
            'content-type': 'application/json',
            'x-chaos-proxy': 'injected',
          });
        }
        if (!res.writableEnded) {
          res.end(payload);
        }
        return;
      }
      const proxyReq = http.request(
        {
          host: targetHost,
          port: targetPort,
          path: req.url ?? '/',
          method: req.method ?? 'GET',
          headers: req.headers,
          agent: false,
        },
        (proxyRes) => {
          if (res.destroyed || res.writableEnded) {
            proxyRes.resume();
            return;
          }
          if (!res.headersSent) {
            res.writeHead(proxyRes.statusCode ?? 502, proxyRes.headers);
          }
          const abortClientOnTruncatedUpstream = () => {
            if (!proxyRes.complete && !res.writableEnded && !res.destroyed) {
              res.destroy();
            }
          };
          proxyRes.once('aborted', abortClientOnTruncatedUpstream);
          proxyRes.once('close', abortClientOnTruncatedUpstream);
          proxyRes.pipe(res);
        }
      );
      req.once('close', () => {
        if (!req.complete && !proxyReq.destroyed) {
          proxyReq.destroy();
        }
      });
      res.once('close', () => {
        if (!res.writableEnded && !proxyReq.destroyed) {
          proxyReq.destroy();
        }
      });
      proxyReq.on('error', () => {
        if (res.destroyed || res.writableEnded) {
          return;
        }
        if (!res.headersSent) {
          res.writeHead(502, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'upstream_unreachable' }));
        } else {
          res.destroy();
        }
      });
      req.pipe(proxyReq);
    };

    if (rule && rule.delayMs && rule.delayMs > 0) {
      const timer = setTimeout(() => {
        pendingTimers.delete(timer);
        execute();
      }, rule.delayMs);
      pendingTimers.add(timer);
      const cancelTimer = () => {
        aborted = true;
        if (pendingTimers.delete(timer)) {
          clearTimeout(timer);
        }
      };
      req.once('close', cancelTimer);
      res.once('close', cancelTimer);
    } else {
      execute();
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  const port = typeof addr === 'object' && addr !== null ? addr.port : 0;

  return {
    port,
    url: `http://127.0.0.1:${port}`,
    getStats: () => ({ requests, injectedFaults }),
    setRule: (rule) => {
      activeRule = rule;
    },
    close: () => {
      for (const timer of pendingTimers) {
        clearTimeout(timer);
      }
      pendingTimers.clear();
      return new Promise((resolve) => {
        server.close(() => resolve());
        if (typeof server.closeAllConnections === 'function') {
          server.closeAllConnections();
        }
      });
    },
  };
}
