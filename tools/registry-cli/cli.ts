import { command, flag, group } from '@kjanat/dreamcli';
import { claim, complete, createClient, recover } from '@/tools/registry-cli/consume.ts';
import { publicActionCLI } from '@/actions/src/public-action-cli.ts';
import { verifyPackage, waitForPublication } from '@/actions/src/publish.ts';
import { authorizeStatus } from '@/tools/registry-cli/status-admin.ts';

const verify = command('verify')
	.description(
		'Check package files against SHA256SUMS and the distributed asset digest',
	)
	.flag(
		'directory',
		flag.string().default('artifacts').describe('Package directory'),
	)
	.flag(
		'asset',
		flag.string().default('plugin.wasm').describe('Wasm asset filename'),
	)
	.flag('kind', flag.enum(['core', 'component', 'manifest']).default('component').describe('Execution kind'))
	.flag('sha256', flag.string().required().describe('Expected distributed asset SHA-256'))
	.action(async ({ flags, out }) => {
		const pkg = await verifyPackage(flags.directory, flags.asset, flags.sha256, flags.kind);
		out.json({
			sha256: pkg.sha256,
			files: pkg.files.map(({ name, sha256, size }) => ({
				name,
				sha256,
				size,
			})),
		});
	});

const wait = command('wait')
	.description('Resume observation of an existing registry submission')
	.flag('id', flag.string().required().describe('Registry submission UUID'))
	.flag(
		'sha256',
		flag.string().required().describe('Submitted artifact SHA-256'),
	)
	.flag(
		'receipt',
		flag
			.string()
			.default('publication.json')
			.describe('Publication progress receipt'),
	)
	.flag(
		'timeout-seconds',
		flag.number().default(1800).describe('Publication deadline'),
	)
	.action(async ({ flags }) => {
		if (
			!Number.isInteger(flags['timeout-seconds'])
			|| flags['timeout-seconds'] < 1
			|| flags['timeout-seconds'] > 7200
		) {
			throw new Error('Timeout must be between 1 and 7200 seconds');
		}
		await waitForPublication(flags.id, flags.sha256, flags.receipt, {
			timeoutMs: flags['timeout-seconds'] * 1000,
		});
	});

const consume = group('consume')
	.description('Claim and complete registry validation work')
	.command(
		command('claim')
			.description('Claim pending work for this validator run')
			.flag(
				'directory',
				flag
					.string()
					.default('.registry')
					.describe('Receipt and lease directory'),
			)
			.action(async ({ flags }) => {
				await claim(flags.directory, createClient());
			}),
	)
	.command(
		command('complete')
			.description('Record successful publication or deterministic rejection')
			.flag('lease', flag.string().required().describe('Claim lease file'))
			.flag(
				'status',
				flag
					.enum(['published', 'rejected'])
					.required()
					.describe('Terminal result'),
			)
			.action(async ({ flags }) => {
				await complete(flags.lease, flags.status, createClient());
			}),
	)
	.command(
		command('recover')
			.description('Reject deterministic failures or schedule validation again')
			.flag('lease', flag.string().required().describe('Claim lease file'))
			.flag(
				'report',
				flag
					.array(flag.string())
					.default([])
					.describe('Admission or merge report; repeat for each report'),
			)
			.action(async ({ flags }) => {
				await recover(flags.lease, flags.report, createClient());
			}),
	);

export const registryCLI = publicActionCLI
	.command(verify)
	.command(wait)
	.command(consume)
	.command(
		command('status-actor')
			.description(
				'Authorize and record the dispatcher for a registry status change',
			)
			.flag(
				'output',
				flag.string().required().describe('Trusted actor JSON destination'),
			)
			.action(async ({ flags }) => {
				await authorizeStatus(flags.output);
			}),
	);

if (import.meta.main) await registryCLI.run();
