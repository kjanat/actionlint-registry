import { expect, test } from 'bun:test';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const registryCheckout = resolve(import.meta.dir, '../..');
const publicCLI = join(registryCheckout, 'actions/src/public-action-cli.ts');
const maintenanceCLI = join(registryCheckout, 'tools/registry-cli/cli.ts');

for (const mode of ['composite action', 'direct invocation', 'maintenance CLI']) {
	test(`${mode} resolves fixture files and runs Git in the caller's checkout`, async () => {
		const workspace = await realpath(await mkdtemp(join(tmpdir(), 'plugin checkout ')));
		try {
			execFileSync('git', ['init', '--quiet', workspace]);
			await writeFile(
				join(workspace, 'fixture.ts'),
				`
				import { execFileSync } from 'node:child_process';
				import { writeFileSync } from 'node:fs';
				export function prepare({ directory }) {
					writeFileSync(directory + '/report.txt', execFileSync('git', ['rev-parse', '--show-toplevel']));
				}
			`,
			);
			const composite = mode === 'composite action';
			const env: NodeJS.ProcessEnv = {
				...process.env,
				GITHUB_WORKSPACE: composite ? workspace : join(workspace, 'unused'),
			};
			if (mode === 'direct invocation') delete env.GITHUB_ACTION_PATH;
			else env.GITHUB_ACTION_PATH = join(registryCheckout, 'publish');

			execFileSync(process.execPath, [
				mode === 'maintenance CLI' ? maintenanceCLI : publicCLI,
				'fixture',
				'--fixture',
				'fixture.ts',
				'--actionlint',
				'unused',
				'--directory',
				'.',
				'--phase',
				'prepare',
			], { cwd: composite ? registryCheckout : workspace, env });

			expect((await readFile(join(workspace, 'report.txt'), 'utf8')).trim()).toBe(workspace);
		} finally {
			await rm(workspace, { recursive: true, force: true });
		}
	});
}
