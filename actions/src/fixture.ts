import { pathToFileURL } from 'node:url';
import { execute, executeResult, object, strings } from '@/actions/src/process.ts';

// Trusted publisher fixtures run in child processes with the host's fresh home
// and credential-free environment.
export async function prepareFixture(fixture: string, directory: string) {
	const { prepare } = await import(pathToFileURL(fixture).href);
	if (typeof prepare !== 'function') throw new Error('Fixture must export prepare({directory})');
	await prepare({ directory });
}

export async function verifyFixture(
	fixture: string,
	host: string,
	directory: string,
	allowConfigProcesses = false,
) {
	const loaded: unknown = await import(pathToFileURL(fixture).href);
	const module = object(loaded);
	if (typeof module.verify !== 'function') {
		throw new Error('Fixture must export verify({directory, run})');
	}
	const result: unknown = await module.verify({
		directory,
		run: (args: string[], expected = 0) =>
			execute(host, withProcessConsent(args, allowConfigProcesses), directory, process.env, expected),
		runResult: (args: string[], expected = 0) =>
			executeResult(host, withProcessConsent(args, allowConfigProcesses), directory, process.env, expected),
	});
	const checked = object(result);
	const checks = strings(checked.checks);
	const probe = strings(checked.probe);
	if (checks.length === 0 || probe[0] !== 'check' || !probe.includes('--json')) {
		throw new Error('Fixture must return checks and a check --json probe');
	}
	return { checks, probe };
}

export function withProcessConsent(args: string[], allowConfigProcesses: boolean): string[] {
	return allowConfigProcesses && args[0] === 'check' && !args.includes('--allow-config-processes')
		? [...args, '--allow-config-processes']
		: args;
}
