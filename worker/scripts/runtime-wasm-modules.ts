import { readdir, readFile } from 'node:fs/promises';

const files = await readdir('.dry-run');
export const wasmModules = Object.fromEntries(
	await Promise.all(
		files.filter(name => name.endsWith('.wasm')).map(async name => [name, {
			type: 'wasm' as const,
			contents: await readFile(`.dry-run/${name}`),
		}]),
	),
);
