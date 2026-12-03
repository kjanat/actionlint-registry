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
const installationToken = `ghs_123_${'a'.repeat(600)}.test-payload.test_signature`;
const { privateKey } = generateKeyPairSync('rsa', {
	modulusLength: 2048,
	privateKeyEncoding: { format: 'pem', type: 'pkcs1' },
	publicKeyEncoding: { format: 'pem', type: 'spki' },
});

const callbacks: unknown[] = [];
let outboundRequests = 0;
let callbackFailuresRemaining = 1;
const runtime = new Miniflare({
	telemetry: { enabled: false },
	workers: [{
		config: {
			name: 'registry-deployment-protection-rule-test',
			compatibilityDate: '2026-10-18',
			triggers: [{ type: 'queue', name: 'actionlint-registry-deployment-reviews', maxBatchSize: 1 }],
			manifest: {
				mainModule: 'index.js',
				modules: { 'index.js': { type: 'esm', contents: bundle }, ...wasmModules },
			},
			env: {
				DEPLOYMENT_REVIEWS: { type: 'queue', name: 'actionlint-registry-deployment-reviews' },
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
					outboundRequests++;
					assert.equal(request.method, 'POST');
					if (request.url === 'https://api.github.com/app/installations/123/access_tokens') {
						assert.deepEqual(await request.json(), {
							repository_ids: [1424600475],
							permissions: { deployments: 'write' },
						});
						return Response.json(
							{
								token: installationToken,
								expires_at: new Date(Date.now() + 3600000).toISOString(),
								permissions: { deployments: 'write', metadata: 'read' },
								repositories: [{ id: 1424600475, full_name: 'kjanat/actionlint-registry' }],
							},
							{ status: 201 },
						);
					}
					assert.equal(
						request.url,
						'https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/5678/deployment_protection_rule',
					);
					assert.equal(request.headers.get('authorization'), `Bearer ${installationToken}`);
					if (callbackFailuresRemaining > 0) {
						callbackFailuresRemaining--;
						return new Response(null, { status: 503 });
					}
					callbacks.push(await request.json());
					return new Response(null, { status: 204 });
				},
			},
		},
	}],
});

async function deliver(body: string, signature: string): Promise<{ status: number; result: unknown }> {
	const response = await runtime.dispatchFetch(`${origin}/v1/github/webhooks`, {
		method: 'POST',
		headers: {
			'content-type': 'application/json',
			'x-github-event': 'deployment_protection_rule',
			'x-hub-signature-256': signature,
		},
		body,
	});
	return { status: response.status, result: await response.json() };
}

function payload(event: string, ref: string): string {
	return JSON.stringify({
		action: 'requested',
		environment: 'registry',
		event,
		sha: 'a'.repeat(40),
		ref,
		deployment_callback_url:
			'https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/5678/deployment_protection_rule',
		deployment: null,
		pull_requests: [],
		repository: { id: 1424600475, full_name: 'kjanat/actionlint-registry' },
		installation: { id: 123 },
		sender: { login: 'kjanat' },
	});
}

function sign(body: string): string {
	return `sha256=${createHmac('sha256', webhookSecret).update(body).digest('hex')}`;
}

try {
	const trusted = payload('workflow_dispatch', 'master');
	assert.deepEqual(await deliver(trusted, `sha256=${'0'.repeat(64)}`), {
		status: 401,
		result: { error: 'The webhook signature is missing or invalid.' },
	});
	assert.equal(outboundRequests, 0);
	assert.deepEqual(await deliver(trusted, sign(trusted)), {
		status: 202,
		result: { status: 'queued' },
	});
	await waitForDeploymentReview(() => callbacks.length === 1);
	const untrusted = payload('pull_request', 'refs/pull/7/merge');
	assert.deepEqual(await deliver(untrusted, sign(untrusted)), {
		status: 202,
		result: { status: 'queued' },
	});
	await waitForDeploymentReview(() => callbacks.length === 2);
	assert.deepEqual(callbacks, [
		{
			environment_name: 'registry',
			state: 'approved',
			comment: 'The registry bot approved a workflow_dispatch run on master.',
		},
		{
			environment_name: 'registry',
			state: 'rejected',
			comment: 'The registry environment accepts runs on master only. Received ref: refs/pull/7/merge.',
		},
	]);
	const verdict = { workflowRunID: '5678', environmentName: 'action-bump', state: 'approved', comment: 'Held verdict' };
	callbackFailuresRemaining = 1;
	const queue = await runtime.getQueueProducer('DEPLOYMENT_REVIEWS');
	await queue.send({ kind: 'verdict', review: verdict });
	await waitForDeploymentReview(() => callbacks.length === 3);
	assert.deepEqual(callbacks[2], { environment_name: 'action-bump', state: 'approved', comment: 'Held verdict' });
	assert.equal(outboundRequests, 10);
	console.log('workerd deployment protection rule review passed');
} finally {
	await runtime.dispose();
}
