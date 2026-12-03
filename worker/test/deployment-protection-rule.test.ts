import { describe, expect, test } from 'bun:test';
import {
	decideDeploymentProtectionRuleVerdict,
	parseDeploymentProtectionRuleRequest,
} from '#deployment-protection-rule';

const expectedIdentity = {
	GITHUB_APP_INSTALLATION_ID: '1234',
	REGISTRY_REPOSITORY_ID: '1424600475',
};

const callbackURL =
	'https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/5678/deployment_protection_rule';

function payload(overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		action: 'requested',
		environment: 'registry',
		event: 'push',
		sha: 'a'.repeat(40),
		ref: 'master',
		deployment_callback_url: callbackURL,
		deployment: null,
		pull_requests: [],
		repository: { id: 1424600475, full_name: 'kjanat/actionlint-registry' },
		installation: { id: 1234 },
		sender: { login: 'kjanat' },
		...overrides,
	};
}

interface PolicyRow {
	environmentName: string;
	gitRef: string;
	triggeringEvent: string;
	state: 'approved' | 'rejected';
	comment: string;
}

describe('Deployment protection rule policy', () => {
	const rows: PolicyRow[] = [
		{
			environmentName: 'registry',
			gitRef: 'master',
			triggeringEvent: 'push',
			state: 'approved',
			comment: 'The registry bot approved a push run on master.',
		},
		{
			environmentName: 'registry',
			gitRef: 'master',
			triggeringEvent: 'schedule',
			state: 'approved',
			comment: 'The registry bot approved a schedule run on master.',
		},
		{
			environmentName: 'registry',
			gitRef: 'master',
			triggeringEvent: 'workflow_dispatch',
			state: 'approved',
			comment: 'The registry bot approved a workflow_dispatch run on master.',
		},
		...['pull_request', 'pull_request_target', 'workflow_run', 'workflow_call', 'release', 'repository_dispatch']
			.map((triggeringEvent): PolicyRow => ({
				environmentName: 'registry',
				gitRef: 'master',
				triggeringEvent,
				state: 'rejected',
				comment: 'The registry environment accepts push, schedule, workflow_dispatch runs only.',
			})),
		...[
			'feature',
			'master-copy',
			'refs/heads/master',
			'refs/heads/main',
			'refs/heads/master-copy',
			'refs/tags/master',
			'refs/pull/1/merge',
		]
			.map((gitRef): PolicyRow => ({
				environmentName: 'registry',
				gitRef,
				triggeringEvent: 'push',
				state: 'rejected',
				comment: 'The registry environment accepts runs on master only.',
			})),
		{
			environmentName: 'action-bump',
			gitRef: 'master',
			triggeringEvent: 'push',
			state: 'approved',
			comment: 'The registry bot approved a push run on master.',
		},
		{
			environmentName: 'action-bump',
			gitRef: 'master',
			triggeringEvent: 'workflow_dispatch',
			state: 'approved',
			comment: 'The registry bot approved a workflow_dispatch run on master.',
		},
		...['schedule', 'pull_request', 'pull_request_target', 'workflow_run', 'release']
			.map((triggeringEvent): PolicyRow => ({
				environmentName: 'action-bump',
				gitRef: 'master',
				triggeringEvent,
				state: 'rejected',
				comment: 'The action-bump environment accepts push, workflow_dispatch runs only.',
			})),
		...['feature', 'refs/heads/master', 'refs/tags/master', 'refs/pull/1/merge']
			.map((gitRef): PolicyRow => ({
				environmentName: 'action-bump',
				gitRef,
				triggeringEvent: 'push',
				state: 'rejected',
				comment: 'The action-bump environment accepts runs on master only.',
			})),
		...['github-pages', 'Registry', 'registry ', 'Action-bump', 'action-bump ', 'constructor', '__proto__', 'toString']
			.map((environmentName): PolicyRow => ({
				environmentName,
				gitRef: 'master',
				triggeringEvent: 'push',
				state: 'rejected',
				comment: 'The registry bot has no deployment policy for this environment.',
			})),
	];
	for (const row of rows) {
		test(`It ${row.state === 'approved' ? 'approves' : 'rejects'} ${row.environmentName} on ${row.gitRef} for ${row.triggeringEvent}.`, () => {
			expect(decideDeploymentProtectionRuleVerdict(row)).toEqual({ state: row.state, comment: row.comment });
		});
	}

	test('It reports the environment check before the ref and event checks.', () => {
		expect(
			decideDeploymentProtectionRuleVerdict({
				environmentName: 'github-pages',
				gitRef: 'refs/pull/1/merge',
				triggeringEvent: 'pull_request',
			}).comment,
		).toBe('The registry bot has no deployment policy for this environment.');
		expect(
			decideDeploymentProtectionRuleVerdict({
				environmentName: 'registry',
				gitRef: 'refs/pull/1/merge',
				triggeringEvent: 'pull_request',
			}).comment,
		).toBe('The registry environment accepts runs on master only.');
	});
});

describe('Deployment protection rule payload parsing', () => {
	test('It parses the run ID from the callback URL and keeps the policy inputs.', () => {
		expect(parseDeploymentProtectionRuleRequest(payload(), expectedIdentity)).toEqual({
			environmentName: 'registry',
			triggeringEvent: 'push',
			gitRef: 'master',
			commitSHA: 'a'.repeat(40),
			workflowRunID: '5678',
		});
		expect(
			parseDeploymentProtectionRuleRequest(
				payload({
					deployment_callback_url:
						'https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/12345678901234567890/deployment_protection_rule',
				}),
				expectedIdentity,
			).workflowRunID,
		).toBe('12345678901234567890');
	});

	test('It keeps only a lowercase 40-character hexadecimal commit SHA.', () => {
		for (const sha of [undefined, null, 42, '', 'A'.repeat(40), 'a'.repeat(39), 'a'.repeat(41), 'g'.repeat(40)]) {
			expect(parseDeploymentProtectionRuleRequest(payload({ sha }), expectedIdentity).commitSHA).toBeUndefined();
		}
		expect(
			parseDeploymentProtectionRuleRequest(
				payload({ sha: '0123456789abcdef0123456789abcdef01234567' }),
				expectedIdentity,
			).commitSHA,
		)
			.toBe('0123456789abcdef0123456789abcdef01234567');
	});

	const mismatches: Array<[string, Record<string, unknown>]> = [
		['another installation', { installation: { id: 99 } }],
		['a string installation ID', { installation: { id: '1234' } }],
		['a missing installation', { installation: undefined }],
		['another repository ID', { repository: { id: 99, full_name: 'kjanat/actionlint-registry' } }],
		['a string repository ID', { repository: { id: '1424600475', full_name: 'kjanat/actionlint-registry' } }],
		['another repository name', { repository: { id: 1424600475, full_name: 'attacker/actionlint-registry' } }],
		['a differently cased repository name', {
			repository: { id: 1424600475, full_name: 'Kjanat/actionlint-registry' },
		}],
		['a missing repository', { repository: null }],
		['another action', { action: 'created' }],
		['a callback on another host', {
			deployment_callback_url:
				'https://evil.example/repos/kjanat/actionlint-registry/actions/runs/5678/deployment_protection_rule',
		}],
		['a callback on a lookalike host', {
			deployment_callback_url:
				'https://api.github.com.evil.example/repos/kjanat/actionlint-registry/actions/runs/5678/deployment_protection_rule',
		}],
		['a callback with credentials in the authority', {
			deployment_callback_url:
				'https://api.github.com@evil.example/repos/kjanat/actionlint-registry/actions/runs/5678/deployment_protection_rule',
		}],
		['a plain HTTP callback', {
			deployment_callback_url:
				'http://api.github.com/repos/kjanat/actionlint-registry/actions/runs/5678/deployment_protection_rule',
		}],
		['a callback for another repository', {
			deployment_callback_url:
				'https://api.github.com/repos/attacker/registry/actions/runs/5678/deployment_protection_rule',
		}],
		['a callback with another path', {
			deployment_callback_url: 'https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/5678/approve',
		}],
		['a callback with a trailing slash', { deployment_callback_url: `${callbackURL}/` }],
		['a callback with a query', { deployment_callback_url: `${callbackURL}?redirect=https://evil.example` }],
		['a callback with a fragment', { deployment_callback_url: `${callbackURL}#fragment` }],
		['a callback with run ID zero', {
			deployment_callback_url:
				'https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/0/deployment_protection_rule',
		}],
		['a callback with a leading zero run ID', {
			deployment_callback_url:
				'https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/0123/deployment_protection_rule',
		}],
		['a callback with a non-numeric run ID', {
			deployment_callback_url:
				'https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/abc/deployment_protection_rule',
		}],
		['a callback with a 21-digit run ID', {
			deployment_callback_url: `https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/${
				'1'.repeat(21)
			}/deployment_protection_rule`,
		}],
		['a callback with an encoded path', {
			deployment_callback_url:
				'https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/5678%2F..%2F1/deployment_protection_rule',
		}],
		['a missing callback', { deployment_callback_url: undefined }],
	];
	for (const [name, overrides] of mismatches) {
		test(`It rejects ${name}.`, () => {
			expect(() => parseDeploymentProtectionRuleRequest(payload(overrides), expectedIdentity)).toThrow(
				'The deployment protection rule payload does not match the registry.',
			);
		});
	}
});
