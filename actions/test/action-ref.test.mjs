import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';

const workflow = Bun.YAML.parse(await readFile('.github/workflows/publish-action-ref.yml', 'utf8'));
const paths = workflow.on.push.paths;

function publishes(path, patterns = paths) {
	return patterns.reduce((selected, pattern) => {
		const excluded = pattern.startsWith('!');
		return new Bun.Glob(excluded ? pattern.slice(1) : pattern).match(path) ? !excluded : selected;
	}, false);
}

test('path filters start at the repository root without a leading slash', () => {
	// GitHub path filters with a leading slash never match a pushed file.
	for (const pattern of paths) assert.doesNotMatch(pattern, /^!?\//, pattern);
	const patterns = ['internal/**/*.go', '!internal/**/*test.go'];
	assert.ok(publishes('internal/registry/export.go', patterns));
	assert.equal(publishes('vendor/internal/registry/export.go', patterns), false);
	assert.equal(publishes('internal/registry/export_test.go', patterns), false);
});

test('action filters cover the public CLI dependency graph and exclude registry maintenance', async () => {
	const files = new Set(['cli.ts', 'actions/src/public-action-cli.ts']);
	const parser = new Bun.Transpiler({ loader: 'ts' });
	for (const file of files) {
		assert.ok(publishes(file), file);
		const imports = parser.scanImports((await readFile(file, 'utf8')).replace(/^#![^\n]*\n/, ''));
		for (const { path } of imports) if (path.startsWith('@/')) files.add(path.slice(2));
	}
	for (const file of [
		'tools/registry-cli/cli.ts',
		'tools/registry-cli/consume.ts',
		'tools/registry-cli/status-admin.ts',
		'actions/test/check.test.ts',
		'cmd/registry/admission_test.go',
		'worker/src/index.ts',
		'docs/publishing.md',
		'.github/workflows/pages.yml',
		'adapters/actionlint/README.md',
		'adapters/actionlint/internal/validation/host_test.go',
		'adapters/actionlint/main.go',
		'adapters/actionlint/go.mod',
		'schemas/bundle.go',
		'registry/plugins/example/versions/example.json',
		'package.json',
		'bun.lock',
		'tsconfig.json',
		'scripts/validate.sh',
	]) {
		assert.equal(publishes(file), false, file);
	}
	for (const file of [
		'actions/src/future-module.ts',
		'actions/src/subdirectory/runtime.ts',
		'action.yml',
		'check/action.yml',
		'publish/action.yml',
		'go.mod',
		'go.sum',
		'.github/action-major-version',
		'cmd/registry/main.go',
		'internal/registry/export.go',
		'schemas/receipt.schema.json',
	]) {
		assert.ok(publishes(file), file);
	}
});

test('action major tags advance on verified commits and ignore older deliveries', async (t) => {
	const { execFileSync } = await import('node:child_process');
	const { readFileSync, writeFileSync } = await import('node:fs');
	const { chmod, mkdir, mkdtemp, rm, writeFile } = await import('node:fs/promises');
	const { tmpdir } = await import('node:os');
	const { join } = await import('node:path');
	const root = await mkdtemp(join(tmpdir(), 'action-ref-'));
	t.after(() => rm(root, { recursive: true, force: true }));
	const repo = join(root, 'repo');
	const remote = join(root, 'remote');
	await mkdir(repo);
	const git = (...args) =>
		execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
	git('init', '--bare', remote);
	git('init', '-b', 'master');
	git('remote', 'add', 'origin', remote);
	await mkdir(join(repo, '.github'));
	const commit = async (major, message = 'test') => {
		await writeFile(join(repo, '.github/action-major-version'), major + '\n');
		git('add', '.github/action-major-version');
		git(
			'-c',
			'user.name=Test',
			'-c',
			'user.email=test@example.com',
			'-c',
			'commit.gpgsign=false',
			'commit',
			'--allow-empty',
			'-m',
			message,
		);
		return git('rev-parse', 'HEAD');
	};
	await writeFile(
		join(root, 'gh'),
		[
			'#!/bin/sh',
			'if [ "$*" != "api repos/owner/repo/commits/$GITHUB_SHA --jq .commit.verification.verified" ]; then',
			'  printf "unexpected gh arguments: %s\\n" "$*" >&2',
			'  exit 64',
			'fi',
			'printf "%s\\n" "$VERIFIED"',
			'',
		].join('\n'),
	);
	await chmod(join(root, 'gh'), 0o755);
	const output = join(root, 'github-output');
	const publish = (commit, verified = true) => {
		git('checkout', '--detach', commit);
		git('fetch', '--tags', '--force', 'origin');
		writeFileSync(output, '');
		execFileSync('bash', ['-eo', 'pipefail', '-c', workflow.jobs.publish.steps.at(-1).run], {
			cwd: repo,
			stdio: 'pipe',
			env: {
				...process.env,
				PATH: root + ':' + process.env.PATH,
				GITHUB_OUTPUT: output,
				GITHUB_SHA: commit,
				GITHUB_REPOSITORY: 'owner/repo',
				VERIFIED: String(verified),
			},
		});
		return readFileSync(output, 'utf8');
	};
	const tag = major => git('ls-remote', 'origin', 'refs/tags/action/v' + major).split('\t')[0];
	const first = await commit('1');
	const second = await commit('1');
	const third = await commit('2');
	assert.throws(() => publish(first, false));
	assert.equal(tag('1'), '');
	assert.equal(publish(first), 'tag=action/v1\n');
	publish(second);
	publish(first);
	publish(second);
	assert.equal(publish(third), 'tag=action/v2\n');
	assert.equal(tag('1'), second);
	assert.equal(tag('2'), third);
	git('checkout', '--detach', first);
	const diverged = await commit('1', 'diverged');
	assert.notEqual(diverged, second);
	assert.throws(() => publish(diverged), error => /::error::refs\/tags\/action\/v1 points at /.test(error.stdout));
	assert.equal(tag('1'), second);
	const invalid = await commit('one');
	assert.throws(() => publish(invalid), error => /::error file=\.github\/action-major-version::/.test(error.stdout));
	assert.equal(tag('one'), '');
});
