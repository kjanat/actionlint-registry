import { mkdir, mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import manifest from '../package.json' with { type: 'json' };

const destination = resolve(process.argv[2] ?? 'npm-dist');
await mkdir(destination, { recursive: true });
if ((await readdir(destination)).length) throw new Error('npm output directory must be empty');

function run(command: string[], cwd = process.cwd()) {
	const result = Bun.spawnSync(command, { cwd, stdout: 'pipe', stderr: 'inherit' });
	if (result.exitCode !== 0) throw new Error(`${command.join(' ')} failed (${result.exitCode})`);
	return result.stdout.toString();
}

run(['npm', 'pack', '--ignore-scripts', '--pack-destination', destination]);
const files = await readdir(destination);
if (files.length !== 1 || !files[0]?.endsWith('.tgz')) throw new Error('Expected exactly one npm tarball');
const tarball = join(destination, files[0]);
const entries = run(['tar', '-tzf', tarball]).trim().split('\n');
if (
	entries.some(path =>
		!/^package\/(?:LICENSE|README\.md|package\.json|cli\.ts|tsconfig\.json|actions\/src\/.*)$/u
			.test(path)
	)
) {
	throw new Error('Unexpected non-public file in npm package');
}
const project = await mkdtemp(join(tmpdir(), 'registry-npm-'));
try {
	await Bun.write(join(project, 'package.json'), JSON.stringify({ name: 'consumer', version: '9.9.9' }));
	run(['npm', 'install', '--ignore-scripts', '--no-audit', '--no-fund', tarball], project);
	const binary = join(project, 'node_modules', '.bin', 'actionlint-registry');
	const help = run([binary, '--help', '--hyperlinks'], project);
	if (!help.includes('submit') || help.includes('consume') || help.includes('status-actor')) {
		throw new Error('Unexpected public CLI commands');
	}
	const submit = run([binary, 'submit', '--help', '--hyperlinks'], project);
	if (!submit.includes('--provider') || !submit.includes('--sha256')) {
		throw new Error('Missing public submission flags');
	}
	for (const output of [help, submit]) {
		for (const link of [
			'https://github.com/kjanat/actionlint-registry',
			`https://www.npmjs.com/package/${manifest.name}/v/${manifest.version}`,
		]) {
			if (!output.includes(link)) throw new Error(`Missing help link: ${link}`);
		}
		if (!output.includes(manifest.version) || output.includes('9.9.9')) throw new Error('Wrong help version');
	}
	if (run([binary, '--version'], project).trim() !== manifest.version) throw new Error('Wrong installed version');
	console.log(`Verified installed package: ${tarball}`);
} finally {
	await rm(project, { recursive: true, force: true });
}
