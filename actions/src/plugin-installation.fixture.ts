import { expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { prepareFixture, verifyFixture, withProcessConsent } from './fixture.ts';
import { executeResult } from './process.ts';

function input(name: string) {
	const value = process.env['REGISTRY_FIXTURE_' + name];
	if (!value) throw new Error('Missing fixture input: ' + name);
	return value;
}

const phase = input('PHASE');
const project = process.cwd();
const fixture = input('MODULE');
const host = input('HOST');
const consent = process.env.REGISTRY_FIXTURE_PROCESS_CONSENT === 'true';
const record = (value: unknown) => writeFile(input('RESULT'), JSON.stringify(value), { flag: 'wx' });
async function expectUnchangedConfiguration() {
	const bytes = await readFile(join(project, '.github', 'actionlint.yaml'));
	expect(createHash('sha256').update(bytes).digest('hex')).toBe(input('CONFIG_DIGEST'));
}

switch (phase) {
	case 'prepare':
		test('publisher fixture prepares the installation project', async () => {
			await prepareFixture(fixture, project);
			await record({});
		});
		break;
	case 'installed':
		test('installed plugin runs the publisher checks and completes the analysis probe', async () => {
			const result = await verifyFixture(fixture, host, project, consent);
			await expectUnchangedConfiguration();
			const probe = await executeResult(host, withProcessConsent(result.probe, consent), project, process.env, [0, 1]);
			const analysis = JSON.parse(probe.stdout);
			expect(analysis.completed).toBe(true);
			expect([0, 1]).toContain(analysis.exit_code);
			expect(analysis.diagnostics).toBeArray();
			await expectUnchangedConfiguration();
			await record(result);
		});
		break;
	case 'offline':
		test('cached plugin reproduces the installed fixture results offline', async () => {
			const expected = JSON.parse(await readFile(input('BASELINE'), 'utf8'));
			expect(await verifyFixture(fixture, host, project, consent)).toEqual(expected);
			await expectUnchangedConfiguration();
			await record({});
		});
		break;
	case 'missing-cache':
		test('host reports a plugin error after removal of the cached artifact', async () => {
			const { probe } = JSON.parse(await readFile(input('BASELINE'), 'utf8'));
			const missing = await executeResult(host, withProcessConsent(probe, consent), project, process.env, 3);
			expect(missing.stdout.trim()).toBe('');
			expect(missing.stderr.toLowerCase()).toContain('plugin');
			await expectUnchangedConfiguration();
			await record({});
		});
		break;
	default:
		throw new Error('Unknown fixture phase: ' + phase);
}
