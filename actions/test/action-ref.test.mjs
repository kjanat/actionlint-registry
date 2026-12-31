import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';

const workflow = Bun.YAML.parse(await readFile('.github/workflows/publish-action-ref.yml', 'utf8'));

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
