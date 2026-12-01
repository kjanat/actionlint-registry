import assert from 'node:assert/strict';
import { test } from 'node:test';
import { waitForCatalogueRelease } from '@/actions/src/catalogue-visibility.ts';
import { HTTPError } from '@/actions/src/http.ts';

test('waits for the package and exact release in its production manifest', async () => {
	const name = 'github.com/owner/repo/plugin';
	const manifest = 'plugins/' + 'a'.repeat(64) + '/index.json';
	let indexReads = 0;
	let manifestReads = 0;
	await waitForCatalogueRelease(
		name,
		'v1',
		{
			async json(url) {
				if (url === 'https://plugins.actionlint.kjanat.dev/index.json') {
					return { plugins: ++indexReads === 1 ? [] : [{ name, manifest }] };
				}
				assert.equal(url, 'https://plugins.actionlint.kjanat.dev/' + manifest);
				if (++manifestReads === 1) throw new HTTPError(404);
				return { versions: [{ version: manifestReads === 2 ? '1' : 'v1' }] };
			},
		},
		AbortSignal.timeout(5000),
		1,
	);
	assert.equal(indexReads, 4);
	assert.equal(manifestReads, 3);
});

test('stale catalogue times out and permanent failures surface immediately', async () => {
	await assert.rejects(
		waitForCatalogueRelease('example', 'v1', {
			async json() {
				return { plugins: [] };
			},
		}, AbortSignal.timeout(10)),
		/Timed out.*example@v1/,
	);
	const denied = new HTTPError(403);
	await assert.rejects(
		waitForCatalogueRelease('example', 'v1', {
			async json() {
				throw denied;
			},
		}),
		error => error === denied,
	);
});
