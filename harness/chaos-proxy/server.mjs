// SPDX-License-Identifier: MIT
// Socketless non-root HTTP chaos proxy for Ground-Truth Labs (Rule Zero — 0 docker.sock).

import * as http from 'node:http';

export async function startSocketlessChaosProxy(targetHost, targetPort, initialRule = null) {
  let activeRule = initialRule;
  let requests = 0;
  let injectedFaults = 0;

  const server = http.createServer((req, res) => {
    requests += 1;
    const rule = activeRule;
    const execute = () => {
      if (rule && rule.resetSocket) {
        injectedFaults += 1;
        req.socket.destroy();
        return;
      }
      if (rule && typeof rule.status === 'number') {
        injectedFaults += 1;
        const payload = rule.body ?? JSON.stringify({ error: 'chaos_injected', status: rule.status });
        res.writeHead(rule.status, {
          'content-type': 'application/json',
          'x-chaos-proxy': 'injected',
        });
        res.end(payload);
        return;
      }
      const proxyReq = http.request(
        {
          host: targetHost,
          port: targetPort,
          path: req.url ?? '/',
          method: req.method ?? 'GET',
          headers: req.headers,
        },
        (proxyRes) => {
          res.writeHead(proxyRes.statusCode ?? 502, proxyRes.headers);
          proxyRes.pipe(res);
        }
      );
      proxyReq.on('error', () => {
        res.writeHead(502, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'upstream_unreachable' }));
      });
      req.pipe(proxyReq);
    };

    if (rule && rule.delayMs && rule.delayMs > 0) {
      setTimeout(execute, rule.delayMs);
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
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
      }),
  };
}
