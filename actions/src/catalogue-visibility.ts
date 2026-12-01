import { setTimeout as sleep } from 'node:timers/promises';
import { HTTPClient, HTTPError, TransportError } from '@/actions/src/http.ts';
import { object } from '@/actions/src/process.ts';

const catalogue = 'https://plugins.actionlint.kjanat.dev/';

export async function waitForCatalogueRelease(
	name: string,
	tag: string,
	http: Pick<HTTPClient, 'json'> = new HTTPClient(),
	deadline = AbortSignal.timeout(600_000),
	pollIntervalMs = 15_000,
): Promise<void> {
	const request = { signal: deadline, cache: 'no-store' } as const;
	while (!deadline.aborted) {
		let delay = pollIntervalMs;
		try {
			const index = await http.json(catalogue + 'index.json', request);
			if (!Array.isArray(index.plugins)) throw new Error('Invalid registry catalogue');
			const entry = index.plugins.map(object).find(plugin =>
				typeof plugin.name === 'string' && plugin.name.toLowerCase() === name.toLowerCase()
			);
			if (entry) {
				if (typeof entry.manifest !== 'string' || !/^plugins\/[0-9a-f]{64}\/index\.json$/u.test(entry.manifest)) {
					throw new Error('Invalid registry manifest path');
				}
				const manifest = await http.json(catalogue + entry.manifest, request);
				if (!Array.isArray(manifest.versions)) throw new Error('Invalid registry version list');
				if (manifest.versions.some(version => object(version).version === tag)) return;
			}
		} catch (error) {
			if (
				!(error instanceof TransportError) && !(error instanceof HTTPError
					&& (error.status === 404 || error.status === 408 || error.status === 429 || error.status >= 500))
			) throw error;
			if (error instanceof HTTPError) delay = Math.max(delay, error.retryAfter);
		}
		try {
			await sleep(delay, undefined, { signal: deadline });
		} catch (error) {
			if (!deadline.aborted) throw error;
		}
	}
	throw new Error(`Timed out waiting for the production catalogue to expose ${name}@${tag}`);
}
