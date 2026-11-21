import { valid } from 'semver';
import { canonicalPackageName } from '../review/packages.js';
import type { Ecosystem } from '../review/packages.js';

export const NPM_REGISTRY_URL = 'https://registry.npmjs.org/';
export const PYPI_JSON_URL = 'https://pypi.org/pypi/';

export interface RegistryResult { published: Ecosystem[]; unavailable: boolean }
export type RegistryLookup = (name: string, version: string, signal?: AbortSignal) => Promise<RegistryResult>;

const NPM_NAME = /^(?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/;
const PYPI_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/;

// Which public registries publish this exact name and version. Only the status is read; bodies are discarded.
// A failed check is reported as unavailable, never as "not published".
export function createRegistryLookup(options: { fetch?: typeof fetch; timeoutMs?: number } = {}): RegistryLookup {
  const transport = options.fetch ?? fetch;
  const timeoutMs = options.timeoutMs ?? 4000;
  const published = async (url: string, signal: AbortSignal): Promise<boolean | null> => {
    try {
      const response = await transport(url, { redirect: 'manual', signal, headers: { accept: 'application/json' } });
      await response.body?.cancel();
      if (response.status === 200) return true;
      return response.status === 404 ? false : null;
    } catch { return null; }
  };
  return async (name, version, parentSignal) => {
    const timeout = AbortSignal.timeout(timeoutMs);
    const signal = parentSignal ? AbortSignal.any([timeout, parentSignal]) : timeout;
    const checks: [Ecosystem, Promise<boolean | null>][] = [];
    if (NPM_NAME.test(name) && valid(version) === version) {
      const encoded = name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name);
      checks.push(['npm', published(`${NPM_REGISTRY_URL}${encoded}/${encodeURIComponent(version)}`, signal)]);
    }
    if (PYPI_NAME.test(name)) {
      checks.push(['PyPI', published(`${PYPI_JSON_URL}${encodeURIComponent(canonicalPackageName('PyPI', name))}/${encodeURIComponent(version)}/json`, signal)]);
    }
    const results = await Promise.all(checks.map(async ([ecosystem, check]) => ({ ecosystem, found: await check })));
    return { published: results.filter((r) => r.found === true).map((r) => r.ecosystem), unavailable: results.some((r) => r.found === null) };
  };
}
