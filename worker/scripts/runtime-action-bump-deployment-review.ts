#!/usr/bin/env node

import assert from 'node:assert/strict';
import { createHmac, generateKeyPairSync } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import type { Request as RuntimeRequest } from 'miniflare';
import { Miniflare, Response } from 'miniflare';
import { waitForDeploymentReview } from './wait-for-deployment-review.ts';
import { wasmModules } from './runtime-wasm-modules.ts';

const bundle = await readFile('.dry-run/index.js', 'utf8');
const origin = 'https://registry.actionlint.kjanat.dev';
const webhookSecret = 'runtime-webhook-secret';
const commitSHA = 'c'.repeat(40);
const installationToken = `ghs_123_${'a'.repeat(600)}.test-payload.test_signature`;
const { privateKey } = generateKeyPairSync('rsa', {
	modulusLength: 2048,
	privateKeyEncoding: { format: 'pem', type: 'pkcs1' },
	publicKeyEncoding: { format: 'pem', type: 'spki' },
});
const actionBumpDeploymentReviewHoldsProbe = `
import registryWorker, { ActionBumpDeploymentReviewHolds } from "./index.js";
export default {
	queue: registryWorker.queue,
	fetch(request, env) {
		if (new URL(request.url).pathname === "/probe/action-bump-deployment-review-holds") {
			return env.ACTION_BUMP_DEPLOYMENT_REVIEW_HOLDS.getByName("action-bump-deployment-review-holds-v1").fetch(request);
		}
		return registryWorker.fetch(request, env);
	},
};
export class ActionBumpDeploymentReviewHoldsProbe extends ActionBumpDeploymentReviewHolds {
	async fetch(request) {
		if (request.method === "POST") {
			this.ctx.storage.sql.exec("UPDATE pending_action_bump_deployment_review_holds SET hold_deadline_epoch_seconds = 1");
			await this.alarm();
		}
		return Response.json({
			holds: this.ctx.storage.sql.exec(
				"SELECT workflow_run_id, required_action_major_version_of_run FROM pending_action_bump_deployment_review_holds",
			).toArray(),
			recheckAlarmArmed: (await this.ctx.storage.getAlarm()) !== null,
		});
	}
}`;

const actionMajorVersionFileContentsByRun = new Map([['5678', '1\n'], ['9012', '2\n']]);
const runByCommit = new Map<string, string>();
const callbacks: Array<{ run: string; body: unknown }> = [];
const runtime = new Miniflare({
	telemetry: { enabled: false },
	workers: [{
		config: {
			name: 'registry-action-bump-deployment-review-test',
			compatibilityDate: '2026-10-18',
			triggers: [{ type: 'queue', name: 'actionlint-registry-deployment-reviews', maxBatchSize: 1 }],
			manifest: {
				mainModule: 'probe.js',
				modules: {
					'probe.js': { type: 'esm', contents: actionBumpDeploymentReviewHoldsProbe },
					'index.js': { type: 'esm', contents: bundle },
					...wasmModules,
				},
			},
			exports: { ActionBumpDeploymentReviewHoldsProbe: { type: 'durable-object', storage: 'sqlite' } },
			env: {
				DEPLOYMENT_REVIEWS: { type: 'queue', name: 'actionlint-registry-deployment-reviews' },
				ACTION_BUMP_DEPLOYMENT_REVIEW_HOLDS: {
					type: 'durable-object',
					worker: 'registry-action-bump-deployment-review-test',
					exportName: 'ActionBumpDeploymentReviewHoldsProbe',
				},
				REGISTRY_ORIGIN: { type: 'text', value: origin },
				REGISTRY_REPOSITORY_ID: { type: 'text', value: '1424600475' },
				REGISTRY_WORKFLOW_REF: {
					type: 'text',
					value: 'kjanat/actionlint-registry/.github/workflows/admission.yml@refs/heads/master',
				},
				GITHUB_APP_CLIENT_ID: { type: 'text', value: 'test-client' },
				GITHUB_APP_INSTALLATION_ID: { type: 'text', value: '123' },
				GITHUB_APP_PRIVATE_KEY: { type: 'text', value: privateKey },
				GITHUB_WEBHOOK_SECRET: { type: 'text', value: webhookSecret },
			},
		},
		dev: {
			outboundService: {
				type: 'fetcher',
				handler: async (request: RuntimeRequest) => {
					if (request.url === 'https://api.github.com/app/installations/123/access_tokens') {
						assert.equal(request.method, 'POST');
						const tokenRequest: unknown = await request.json();
						assert.ok(tokenRequest !== null && typeof tokenRequest === 'object' && 'permissions' in tokenRequest);
						const requestedPermissions = tokenRequest.permissions;
						assert.ok(requestedPermissions !== null && typeof requestedPermissions === 'object');
						return Response.json(
							{
								token: installationToken,
								expires_at: new Date(Date.now() + 3600000).toISOString(),
								permissions: { ...requestedPermissions, metadata: 'read' },
								repositories: [{ id: 1424600475, full_name: 'kjanat/actionlint-registry' }],
							},
							{ status: 201 },
						);
					}
					assert.equal(request.headers.get('authorization'), `Bearer ${installationToken}`);
					const contentsPrefix =
						'https://api.github.com/repos/kjanat/actionlint-registry/contents/.github/action-major-version?ref=';
					if (request.url.startsWith(contentsPrefix)) {
						assert.equal(request.method, 'GET');
						const run = runByCommit.get(request.url.slice(contentsPrefix.length));
						const fileContents = run === undefined ? undefined : actionMajorVersionFileContentsByRun.get(run);
						assert.notEqual(fileContents, undefined);
						return new Response(fileContents);
					}
					const run =
						/^https:\/\/api\.github\.com\/repos\/kjanat\/actionlint-registry\/actions\/runs\/([0-9]+)\/deployment_protection_rule$/u
							.exec(request.url)?.[1];
					assert.notEqual(run, undefined);
					callbacks.push({ run: String(run), body: await request.json() });
					return new Response(null, { status: 204 });
				},
			},
		},
	}],
});

async function deliverActionBumpDeploymentProtectionRule(run: string): Promise<{ status: number; result: unknown }> {
	const sha = `${run}${commitSHA}`.slice(0, 40);
	runByCommit.set(sha, run);
	const body = JSON.stringify({
		action: 'requested',
		environment: 'action-bump',
		event: 'workflow_dispatch',
		sha,
		ref: 'master',
		deployment_callback_url:
			`https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/${run}/deployment_protection_rule`,
		deployment: null,
		pull_requests: [],
		repository: { id: 1424600475, full_name: 'kjanat/actionlint-registry' },
		installation: { id: 123 },
		sender: { login: 'kjanat' },
	});
	const response = await runtime.dispatchFetch(`${origin}/v1/github/webhooks`, {
		method: 'POST',
		headers: {
			'content-type': 'application/json',
			'x-github-event': 'deployment_protection_rule',
			'x-hub-signature-256': `sha256=${createHmac('sha256', webhookSecret).update(body).digest('hex')}`,
		},
		body,
	});
	return { status: response.status, result: await response.json() };
}

try {
	assert.deepEqual(await deliverActionBumpDeploymentProtectionRule('5678'), {
		status: 202,
		result: { status: 'queued' },
	});
	assert.deepEqual(await deliverActionBumpDeploymentProtectionRule('9012'), {
		status: 202,
		result: { status: 'queued' },
	});
	await waitForDeploymentReview(() => callbacks.length === 1);
	assert.deepEqual(callbacks, [{
		run: '5678',
		body: {
			environment_name: 'action-bump',
			state: 'approved',
			comment: 'The registry bot approved action major version 1. '
				+ 'The deployed registry worker serves action major version 1.',
		},
	}]);
	await waitForDeploymentReview(async () => {
		const response = await runtime.dispatchFetch(`${origin}/probe/action-bump-deployment-review-holds`);
		const result = await response.json();
		return typeof result === 'object' && result !== null && 'holds' in result && Array.isArray(result.holds)
			&& result.holds.length === 1;
	});
	const holdsProbe = await runtime.dispatchFetch(`${origin}/probe/action-bump-deployment-review-holds`);
	assert.deepEqual(await holdsProbe.json(), {
		holds: [{ workflow_run_id: '9012', required_action_major_version_of_run: 2 }],
		recheckAlarmArmed: true,
	});
	const release = await runtime.dispatchFetch(`${origin}/probe/action-bump-deployment-review-holds`, {
		method: 'POST',
	});
	assert.equal(release.status, 200);
	assert.deepEqual(await release.json(), { holds: [], recheckAlarmArmed: true });
	await waitForDeploymentReview(() => callbacks.length === 2);
	assert.deepEqual(callbacks[1], {
		run: '9012',
		body: {
			environment_name: 'action-bump',
			state: 'rejected',
			comment: 'The deployed registry worker serves action major version 1. This run needs action major version 2. '
				+ 'No registry worker with that version deployed within 30 minutes.',
		},
	});
	console.log('workerd queued action-bump approval, hold, and expired verdict passed');
} finally {
	await runtime.dispose();
}
