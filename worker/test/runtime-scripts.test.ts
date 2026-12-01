import { expect, test } from 'bun:test';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';

const workerDirectory = join(import.meta.dir, '..');
const runtimeScriptsDirectory = join(workerDirectory, 'scripts');
const runtimeScriptModulesImportedByOtherRuntimeScripts = new Set(['runtime-wasm-modules.ts']);

async function runtimeTestScriptNames(): Promise<string[]> {
	return (await readdir(runtimeScriptsDirectory))
		.filter(name => /^runtime-.*\.ts$/u.test(name) && !runtimeScriptModulesImportedByOtherRuntimeScripts.has(name))
		.sort();
}

function gitIndexModeOfWorkerFile(relativePath: string): string {
	const listing = Bun.spawnSync(['git', 'ls-files', '--stage', '--', relativePath], { cwd: workerDirectory });
	expect(listing.exitCode).toBe(0);
	return listing.stdout.toString().split(' ')[0] ?? '';
}

async function runtimeTestScriptsListedInTestRuntimeCommand(): Promise<string[]> {
	const manifest: unknown = JSON.parse(await readFile(join(workerDirectory, 'package.json'), 'utf8'));
	if (manifest === null || typeof manifest !== 'object' || !('scripts' in manifest)) return [];
	const scripts = manifest.scripts;
	if (scripts === null || typeof scripts !== 'object' || !('test:runtime' in scripts)) return [];
	const command = scripts['test:runtime'];
	if (typeof command !== 'string') return [];
	return [...command.matchAll(/scripts\/(runtime-[^\s]+\.ts)/gu)].flatMap(match => match[1] ?? []).sort();
}

// Bun ignores Miniflare's local dispatchFetch routing and sends the request to the real host.
test('Every runtime test script runs under Node through test:runtime', async () => {
	const names = await runtimeTestScriptNames();
	expect(names.length).toBeGreaterThan(0);
	for (const name of names) {
		expect({ name, firstLine: (await readFile(join(runtimeScriptsDirectory, name), 'utf8')).split('\n')[0] })
			.toEqual({ name, firstLine: '#!/usr/bin/env node' });
		expect({ name, mode: gitIndexModeOfWorkerFile(`scripts/${name}`) }).toEqual({ name, mode: '100755' });
	}
	expect(await runtimeTestScriptsListedInTestRuntimeCommand()).toEqual(names);
});
