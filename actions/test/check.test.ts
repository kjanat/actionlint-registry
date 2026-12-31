import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { checkCandidate, checkPublished } from '@/actions/src/check.ts';
import { cleanEnvironment, execute, object } from '@/actions/src/process.ts';

for (const local of [false, true]) {
	test(`OCI rehearsal ${local ? 'from a local layout stays offline' : 'limits network to acquisition'} and binds the root`, () =>
		exerciseOCIRehearsal(local));
}

test('a failed Bun fixture expectation rejects the installation and withholds its receipt', () =>
	exerciseOCIRehearsal(true, true));

async function exerciseOCIRehearsal(local: boolean, failOfflineCheck = false) {
	const directory = await mkdtemp(join(tmpdir(), 'registry-oci-rehearsal-'));
	const rootBytes = JSON.stringify({ schemaVersion: 2, layers: [] });
	const digest = createHash('sha256').update(rootBytes).digest('hex');
	const primaryBytes = 'primary layer bytes differ from the OCI root';
	const primaryDigest = createHash('sha256').update(primaryBytes).digest('hex');
	const reference = `oci://ghcr.io/owner/repo/plugin@sha256:${digest}`;
	const artifact = {
		sha256: digest,
		repository: 'https://github.com/owner/repo',
		plugin_id: 'github.com/owner/repo/plugin',
		plugin_version: '1.0.0',
		kind: 'manifest',
		contract: 'process-v1',
	};
	let catalogue = '';
	let cachedRoot = '';
	let cachedPrimary = '';
	let probes = 0;
	try {
		const host = join(directory, 'host');
		const fixture = join(directory, 'fixture.ts');
		const registry = join(directory, 'registry');
		const report = join(directory, 'candidate.json');
		await writeFile(
			host,
			`#!${process.execPath}
const fs = require('node:fs');
const args = process.argv.slice(2);
if (args[0] !== 'check' || !args.includes('--allow-config-processes') || process.env.HTTPS_PROXY !== 'http://127.0.0.1:1') process.exit(2);
const cache = require('node:path').join(process.platform === 'darwin' ? process.env.HOME + '/Library/Caches' : process.env.LOCALAPPDATA, 'actionlint', 'artifacts');
if (!fs.existsSync(cache + '/${primaryDigest}')) process.exit(2);
if (!fs.existsSync(cache + '/${digest}')) {
	console.error('plugin artifact is not cached');
	process.exit(3);
}
console.log(JSON.stringify({ completed: true, exit_code: 0, diagnostics: [] }));`,
		);
		await writeFile(
			fixture,
			`
export function prepare({ directory }) {
	if (directory !== process.cwd() || process.env.GH_TOKEN) throw Error('Fixture isolation failed');
}
export function verify() {
	console.log('Fixture output is separate from the result');
	const checks = ${failOfflineCheck} && !require('node:fs').existsSync('../catalogue') ? ['offline mismatch'] : ['selected package executed'];
	return { checks, probe: ['check', '--json'] };
}`,
		);
		const checking = checkCandidate({
			actionlint: host,
			fixture,
			registry,
			artifact: reference,
			store: directory,
			report,
			allowConfigProcesses: true,
			...(local ? { ociLayout: join(directory, 'layout') } : {}),
		}, async (binary, args, cwd, env) => {
			if (args[0] === 'version') return JSON.stringify({ version: 'host' });
			if (binary === registry) {
				assert.equal(args[args.indexOf('--artifact') + 1], reference);
				assert.equal(env.HTTPS_PROXY, local ? 'http://127.0.0.1:1' : undefined);
				if (local) assert.equal(args[args.indexOf('--oci-layout') + 1], join(directory, 'layout'));
				const output = args[args.indexOf('--output') + 1];
				assert.ok(output);
				catalogue = output;
				await mkdir(catalogue);
				await writeFile(
					join(catalogue, 'index.json'),
					JSON.stringify({
						plugins: [{
							name: artifact.plugin_id,
							plugin_id: artifact.plugin_id,
						}],
					}),
				);
				if (local) {
					await mkdir(join(catalogue, 'oci-blobs'));
					await writeFile(join(catalogue, 'oci-blobs', digest), rootBytes);
					await writeFile(join(catalogue, 'oci-blobs', primaryDigest), primaryBytes);
				}
				return JSON.stringify({ artifact });
			}
			if (args[0] === 'plugin') {
				assert.equal(env.HTTPS_PROXY, local ? 'http://127.0.0.1:1' : undefined);
				assert.ok(args.includes(artifact.plugin_id));
				assert.ok(env.LOCALAPPDATA);
				assert.ok(env.HOME);
				const cacheBase = process.platform === 'darwin' ? join(env.HOME, 'Library', 'Caches') : env.LOCALAPPDATA;
				const cache = join(cacheBase, 'actionlint', 'artifacts');
				await mkdir(cache, { recursive: true });
				cachedRoot = join(cache, digest);
				cachedPrimary = join(cache, primaryDigest);
				if (local) {
					assert.equal(await readFile(cachedRoot, 'utf8'), rootBytes);
					assert.equal(await readFile(cachedPrimary, 'utf8'), primaryBytes);
				} else {
					await writeFile(cachedRoot, rootBytes);
					await writeFile(cachedPrimary, primaryBytes);
				}
				await mkdir(join(cwd, '.github'));
				await writeFile(join(cwd, '.github', 'actionlint.yaml'), 'plugins: []\n');
				return JSON.stringify({
					plugins: [{
						source: 'candidate',
						sha256: digest,
						name: artifact.plugin_id,
						plugin_id: artifact.plugin_id,
						repository: 'github.com/owner/repo',
						version: 'v1.0.0',
						contract: artifact.contract,
					}],
				});
			}
			assert.equal(env.HTTPS_PROXY, 'http://127.0.0.1:1');
			assert.equal(args[0], 'test');
			if (env.REGISTRY_FIXTURE_PHASE === 'installed' || env.REGISTRY_FIXTURE_PHASE === 'offline') {
				probes++;
				if (probes === 2) await assert.rejects(readFile(join(catalogue, 'index.json')), /ENOENT/);
			}
			return execute(binary, args, cwd, env);
		});
		if (failOfflineCheck) {
			await assert.rejects(
				checking,
				/cached plugin reproduces the installed fixture results offline[\s\S]*offline mismatch|offline mismatch[\s\S]*cached plugin reproduces the installed fixture results offline/,
			);
			await assert.rejects(readFile(report), /ENOENT/);
			return;
		}
		const receipt = await checking;
		assert.equal(probes, 2);
		assert.equal(receipt.artifact.sha256, digest);
		assert.equal(receipt.installation.name, artifact.plugin_id);
		assert.equal(object(JSON.parse(await readFile(report, 'utf8'))).missing_cache_rejected, true);
	} finally {
		await rm(directory, { recursive: true, force: true });
	}
}

test('a candidate report cannot overwrite an OCI layout file', async () => {
	const directory = await mkdtemp(join(tmpdir(), 'registry-layout-report-'));
	try {
		const report = join(directory, 'index.json');
		await writeFile(report, 'original layout index');
		await assert.rejects(
			checkCandidate({
				actionlint: 'unused',
				fixture: 'unused',
				registry: 'unused',
				store: 'unused',
				artifact: `oci://ghcr.io/owner/repo@sha256:${'a'.repeat(64)}`,
				ociLayout: directory,
				report,
			}),
			/overwrite the OCI layout/,
		);
		assert.equal(await readFile(report, 'utf8'), 'original layout index');
	} finally {
		await rm(directory, { recursive: true, force: true });
	}
});

test('delivery requests the actual release tag without synthesizing a version prefix', async () => {
	// Stop at the installer call: a release named 1.0.0 must never request v1.0.0.
	// Capture the installer handoff and stop before installation begins.
	const directory = await mkdtemp(join(tmpdir(), 'registry-delivery-tag-'));
	try {
		const host = join(directory, 'host');
		const fixture = join(directory, 'fixture.ts');
		const receipt = join(directory, 'candidate.json');
		const hostBytes = 'delivery host';
		const fixtureBytes = 'export async function prepare() {}';
		const hash = (value: string) => createHash('sha256').update(value).digest('hex');
		await writeFile(host, hostBytes);
		await writeFile(fixture, fixtureBytes);
		await writeFile(
			receipt,
			JSON.stringify({
				schema_version: 1,
				offline: true,
				missing_cache_rejected: true,
				host: { sha256: hash('candidate host') },
				fixture: { sha256: hash(fixtureBytes) },
				artifact: { repository: 'https://github.com/owner/repo', plugin_version: 'v1.0.0', sha256: 'a'.repeat(64) },
			}),
		);
		for (const tag of ['1.0.0', 'v1.0.0']) {
			const stopped = new Error('Installer handoff verified');
			let installs = 0;
			await assert.rejects(
				checkPublished({
					actionlint: host,
					fixture,
					receipt,
					report: join(directory, 'delivery.json'),
					tag,
				}, async (binary, args, cwd, env, expected) => {
					if (args[0] === 'version') {
						assert.equal(await readFile(binary, 'utf8'), hostBytes);
						return JSON.stringify({ version: 'test host' });
					}
					if (args[0] === 'plugin') {
						assert.deepEqual(args, ['plugin', 'install', 'github.com/owner/repo', '--version', tag, '--json']);
						installs++;
						throw stopped;
					}
					return execute(binary, args, cwd, env, expected);
				}, async (name, version) => {
					assert.equal(name, 'github.com/owner/repo');
					assert.equal(version, tag);
				}),
				(error) => error === stopped,
			);
			assert.equal(installs, 1);
		}
	} finally {
		await rm(directory, { recursive: true, force: true });
	}
});

test('a report cannot replace candidate bytes or its delivery receipt', async () => {
	const directory = await mkdtemp(join(tmpdir(), 'registry-report-'));
	try {
		const artifact = join(directory, 'plugin.wasm');
		await writeFile(artifact, 'candidate bytes');
		await assert.rejects(
			checkCandidate({
				actionlint: process.execPath,
				fixture: 'unused.ts',
				registry: 'unused',
				artifact,
				store: directory,
				report: artifact,
			}),
			/overwrite an input/,
		);
		assert.equal(await readFile(artifact, 'utf8'), 'candidate bytes');
		await assert.rejects(
			checkPublished({
				tag: '1.0.0',
				actionlint: process.execPath,
				fixture: 'unused.ts',
				receipt: artifact,
				report: artifact,
			}),
			/overwrite an input/,
		);
		assert.equal(await readFile(artifact, 'utf8'), 'candidate bytes');
	} finally {
		await rm(directory, { recursive: true, force: true });
	}
});

test('failed verification removes an old success receipt', async () => {
	const directory = await mkdtemp(join(tmpdir(), 'registry-stale-receipt-'));
	try {
		const report = join(directory, 'candidate.json');
		await writeFile(report, '{"offline":true}');
		await assert.rejects(
			checkCandidate({
				actionlint: join(directory, 'missing-host'),
				fixture: 'unused.ts',
				registry: 'unused',
				artifact: 'unused.wasm',
				store: directory,
				report,
			}),
			/ENOENT/,
		);
		await assert.rejects(readFile(report), /ENOENT/);
	} finally {
		await rm(directory, { recursive: true, force: true });
	}
});

test('a failed checker outcome rejects the candidate and removes an old receipt', async () => {
	const directory = await mkdtemp(join(tmpdir(), 'registry-checker-failed-'));
	try {
		const report = join(directory, 'candidate.json');
		const registry = join(directory, 'registry');
		const checker = join(directory, 'checker');
		const artifact = join(directory, 'plugin.wasm');
		await writeFile(report, '{"offline":true}');
		const calls: string[][] = [];
		await assert.rejects(
			checkCandidate({
				actionlint: join(directory, 'host'),
				fixture: join(directory, 'fixture.ts'),
				registry,
				checker,
				artifact,
				store: directory,
				report,
			}, async (binary, args) => {
				calls.push([binary, ...args]);
				return JSON.stringify({ report: { outcome: 'failed', detail: '##[error]forged' } });
			}),
			/Registry checker rejected the candidate: ##\[error\]forged/,
		);
		assert.deepEqual(calls, [[registry, 'check', '--checker', checker, '--artifact', artifact]]);
		await assert.rejects(readFile(report), /ENOENT/);
	} finally {
		await rm(directory, { recursive: true, force: true });
	}
});

test('a passed checker outcome continues to installation', async () => {
	const directory = await mkdtemp(join(tmpdir(), 'registry-checker-passed-'));
	try {
		await writeFile(join(directory, 'host'), 'tested host');
		await writeFile(join(directory, 'fixture.ts'), 'trusted behavioral fixture');
		const calls: string[] = [];
		await assert.rejects(
			checkCandidate({
				actionlint: join(directory, 'host'),
				fixture: join(directory, 'fixture.ts'),
				registry: join(directory, 'registry'),
				checker: join(directory, 'checker'),
				artifact: join(directory, 'plugin.wasm'),
				store: directory,
				report: join(directory, 'candidate.json'),
			}, async (_binary, args) => {
				calls.push(args[0] ?? '');
				if (args[0] === 'check') return JSON.stringify({ report: { outcome: 'passed' } });
				throw new Error('installation started');
			}),
			/installation started/,
		);
		assert.equal(calls[0], 'check');
		assert.ok(calls.length > 1);
	} finally {
		await rm(directory, { recursive: true, force: true });
	}
});

const layerReport = (outcome: string, detail = '') =>
	JSON.stringify({ report: { outcome, detail }, release_sha256: '0'.repeat(64) });

for (
	const [name, output, rejection] of [
		[
			'passes every platform layer',
			`${layerReport('passed')}\n${layerReport('unsupported', 'future')}\n`,
			/installation started/,
		],
		[
			'fails one platform layer',
			`${layerReport('passed')}\n${layerReport('failed', 'wrong record')}\n`,
			/Registry checker rejected the candidate: wrong record/,
		],
		['produces no layer report', '\n', /Registry checker produced no report/],
	] as const
) {
	test(`an OCI candidate whose checker ${name}`, async () => {
		const directory = await mkdtemp(join(tmpdir(), 'registry-checker-oci-'));
		try {
			await writeFile(join(directory, 'host'), 'tested host');
			await writeFile(join(directory, 'fixture.ts'), 'trusted behavioral fixture');
			const reference = `oci://ghcr.io/owner/repo/plugin@sha256:${'0'.repeat(64)}`;
			const calls: string[][] = [];
			await assert.rejects(
				checkCandidate({
					actionlint: join(directory, 'host'),
					fixture: join(directory, 'fixture.ts'),
					registry: join(directory, 'registry'),
					checker: join(directory, 'checker'),
					artifact: reference,
					ociLayout: join(directory, 'layout'),
					store: directory,
					report: join(directory, 'candidate.json'),
				}, async (binary, args) => {
					calls.push([binary, ...args]);
					if (args[0] === 'check') return output;
					throw new Error('installation started');
				}),
				rejection,
			);
			assert.deepEqual(calls[0], [
				join(directory, 'registry'),
				'check',
				'--checker',
				join(directory, 'checker'),
				'--artifact',
				reference,
				'--oci-layout',
				join(directory, 'layout'),
			]);
		} finally {
			await rm(directory, { recursive: true, force: true });
		}
	});
}

test('failed delivery preflight removes an old delivery report', async () => {
	const directory = await mkdtemp(join(tmpdir(), 'registry-delivery-report-'));
	try {
		const receipt = join(directory, 'candidate.json');
		const report = join(directory, 'installation.json');
		await writeFile(receipt, '{}');
		await writeFile(report, '{"offline":true}');
		await assert.rejects(
			checkPublished({ actionlint: 'unused', fixture: 'unused.ts', receipt, report, tag: '1.0.0' }),
			/successful candidate receipt/,
		);
		await assert.rejects(readFile(report), /ENOENT/);
		assert.equal(await readFile(receipt, 'utf8'), '{}');
	} finally {
		await rm(directory, { recursive: true, force: true });
	}
});

test('fixture processes receive a fresh home and no inherited credentials', async () => {
	const directory = await mkdtemp(join(tmpdir(), 'registry-environment-'));
	try {
		const environment = cleanEnvironment(directory, join(directory, 'cache'));
		const output = await execute(
			process.execPath,
			['-e', 'console.log(JSON.stringify(process.env))'],
			directory,
			environment,
		);
		const actual: unknown = JSON.parse(output);
		assert.ok(actual && typeof actual === 'object');
		assert.equal('GH_TOKEN' in actual, false);
		assert.equal('ACTIONS_ID_TOKEN_REQUEST_TOKEN' in actual, false);
		assert.equal('HOME' in actual && actual.HOME, directory);
		assert.equal(
			'HTTPS_PROXY' in actual && actual.HTTPS_PROXY,
			'http://127.0.0.1:1',
		);
	} finally {
		await rm(directory, { recursive: true, force: true });
	}
});

test('guest output cannot grow the check process without a bound', async () => {
	await assert.rejects(
		execute(
			process.execPath,
			['-e', 'process.stdout.write("x".repeat(3 * 1024 * 1024))'],
			process.cwd(),
			process.env,
		),
		/exceeded 2 MiB/,
	);
});
