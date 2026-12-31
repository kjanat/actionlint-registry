import { expect, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';

const cli = resolve(import.meta.dir, '../../cli.ts');
const digest = 'a'.repeat(64);
const reference = `oci://ghcr.io/owner/plugin@sha256:${digest}`;
const unusualPath = "absent path with spaces ' ; $HOME *";

function rejection(args: string[], env: Record<string, string>) {
	const result = spawnSync(process.execPath, [cli, ...args], {
		encoding: 'utf8',
		env: { PATH: process.env.PATH, ...env },
	});
	expect(result.error).toBeUndefined();
	expect(result.status).toBeGreaterThan(0);
	return result.stderr;
}

test('check reads optional inputs from the environment and explicit flags take precedence', () => {
	const env = {
		ACTIONLINT_REGISTRY_EXECUTABLE: 'registry',
		ACTIONLINT_REGISTRY_HOST: 'actionlint',
		ACTIONLINT_REGISTRY_FIXTURE: 'fixture.ts',
		ACTIONLINT_REGISTRY_ARTIFACT: '',
		ACTIONLINT_REGISTRY_OCI: reference,
		ACTIONLINT_REGISTRY_OCI_LAYOUT: unusualPath,
		ACTIONLINT_REGISTRY_CANDIDATE_REPORT: unusualPath,
		ACTIONLINT_REGISTRY_KIND: 'manifest',
		ACTIONLINT_REGISTRY_ALLOW_CONFIG_PROCESSES: 'false',
	};
	const args = ['check'];
	expect(rejection(args, env)).toContain('explicit --allow-config-processes consent');
	expect(rejection([...args, '--allow-config-processes'], env)).toContain('Report must not overwrite the OCI layout');
	expect(rejection(args, { ...env, ACTIONLINT_REGISTRY_ALLOW_CONFIG_PROCESSES: 'true' })).toContain(
		'Report must not overwrite the OCI layout',
	);
	expect(rejection(args, { ...env, ACTIONLINT_REGISTRY_ALLOW_CONFIG_PROCESSES: 'invalid' })).toContain(
		'Invalid boolean value',
	);
	expect(rejection([...args, '--artifact', 'candidate.wasm'], env)).toContain('mutually exclusive');
});

test('publish preserves release sources, GitHub identity defaults and literal paths', () => {
	const env = {
		GITHUB_REPOSITORY: 'owner/plugin',
		GITHUB_REF_NAME: 'v1.0.0',
		ACTIONLINT_REGISTRY_HOST: 'actionlint',
		ACTIONLINT_REGISTRY_FIXTURE: 'fixture.ts',
		ACTIONLINT_REGISTRY_CANDIDATE_RECEIPT: unusualPath,
		ACTIONLINT_REGISTRY_ASSET: '',
		ACTIONLINT_REGISTRY_SHA256: '',
		ACTIONLINT_REGISTRY_OCI: reference,
	};
	expect(rejection(['publish'], env)).toContain(unusualPath);
	expect(rejection(['publish', '--asset', 'plugin.wasm'], env)).toContain('mutually exclusive');
	expect(rejection(['publish'], { ...env, GITHUB_REF_NAME: '', ACTIONLINT_REGISTRY_TAG: 'v2.0.0' })).toContain(
		unusualPath,
	);
	expect(rejection(['publish'], {
		...env,
		ACTIONLINT_REGISTRY_OCI: '',
		ACTIONLINT_REGISTRY_ASSET: 'plugin.wasm',
		ACTIONLINT_REGISTRY_SHA256: digest,
		ACTIONLINT_REGISTRY_DIRECTORY: unusualPath,
	})).toContain(`${unusualPath}/SHA256SUMS`);
});

test('public package bin points to the Bun shebang and excludes maintenance commands', () => {
	const result = spawnSync(process.execPath, [cli, '--help'], { encoding: 'utf8' });
	expect(result.status).toBe(0);
	expect(result.stdout).toContain('submit');
	expect(result.stdout).not.toContain('consume');
	expect(result.stdout).not.toContain('status-actor');
	const old = spawnSync(process.execPath, [resolve(import.meta.dir, '../src/public-action-cli.ts'), '--help'], {
		encoding: 'utf8',
	});
	expect(old.status).toBe(0);
	expect(old.stdout).toBe(result.stdout);
});
