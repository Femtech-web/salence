import { lookup } from 'node:dns';
import { isIP } from 'node:net';
import { Agent, setGlobalDispatcher } from 'undici';

// CLI-only recovery for the observed regional Cloudflare routing problem.
// No fixed CDN addresses, origin rewrites, TLS bypass or automatic paid retries.
if (process.env.TELEGRAPH_DNS === 'google') {
  const permitted = new Set([
    'devnode.telegraphprotocol.com', 'ethereum-sepolia-rpc.publicnode.com',
    'telegraph-evidence-security.truly-learning-app.workers.dev',
  ]);
  setGlobalDispatcher(new Agent({ autoSelectFamily: true, autoSelectFamilyAttemptTimeout: 250, connect: {
    lookup(hostname, options, callback) {
      if (!permitted.has(hostname)) return lookup(hostname, options, callback);
      void (async () => {
        // dns.google itself uses the system resolver, avoiding resolver recursion.
        const response = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=A`, { signal: AbortSignal.timeout(10_000), redirect: 'error' });
        if (!response.ok) throw new Error('Public DNS lookup failed.');
        const data = await response.json() as { Status?: number; Answer?: { type: number; data: string }[] };
        const addresses = data.Status === 0 ? data.Answer?.filter((a) => a.type === 1 && isIP(a.data) === 4).map((a) => ({ address: a.data, family: 4 })) ?? [] : [];
        const first = addresses[0];
        if (!first) throw new Error('Public DNS returned no IPv4 answer.');
        if (options.all) callback(null, addresses);
        else callback(null, first.address, 4);
      })().catch((error: Error) => callback(error, '', 4));
    },
  } }));
}
