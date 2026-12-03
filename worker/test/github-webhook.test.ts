import { afterEach, beforeAll, beforeEach, describe, expect, mock, spyOn, test } from 'bun:test';
import { createHmac } from 'node:crypto';
import { exportPKCS8, generateKeyPair } from 'jose';
import type { PendingActionBumpDeploymentReviewHold } from '#action-bump-deployment-review';
import type { GitHubFetch } from '#github-app';
import type { ActionBumpDeploymentReviewDependencies, GitHubWebhookConfig } from '#github-webhook';
import { handleGitHubWebhookDelivery, maximumGitHubWebhookBodyBytes, processDeploymentReview } from '#github-webhook';

const registryOnlyActionBumpDeploymentReviewDependencies: ActionBumpDeploymentReviewDependencies = {
	embeddedActionMajorVersionOfDeployedWorker: 1,
	holdPendingActionBumpDeploymentReview: async () => {
		throw new Error('The registry webhook tests never hold an action-bump deployment review.');
	},
};

async function deliverAndProcessGitHubWebhook(
	request: Request,
	webhookConfig: GitHubWebhookConfig,
	fetcher: GitHubFetch = outbound => fetch(outbound),
	actionBumpDeploymentReviewDependencies = registryOnlyActionBumpDeploymentReviewDependencies,
): Promise<Response> {
	let reviewResult: Response | undefined;
	const receipt = await handleGitHubWebhookDelivery(request, webhookConfig, async review => {
		reviewResult = await processDeploymentReview(
			review,
			webhookConfig,
			fetcher,
			actionBumpDeploymentReviewDependencies,
		);
	});
	return reviewResult ?? receipt;
}

const webhookSecret = 'webhook-secret-value-for-tests';
const installationToken = 'ghs_webhook_installation_token';
const endpoint = 'https://registry.actionlint.kjanat.dev/v1/github/webhooks';
let privateKey = '';
let logs: string[] = [];

beforeAll(async () => {
	const pair = await generateKeyPair('RS256', { extractable: true });
	privateKey = await exportPKCS8(pair.privateKey);
});

function recordLog(...values: unknown[]): void {
	logs.push(values.map(String).join(' '));
}

beforeEach(() => {
	logs = [];
	spyOn(console, 'info').mockImplementation(recordLog);
	spyOn(console, 'error').mockImplementation(recordLog);
});

afterEach(() => {
	mock.restore();
});

function config(overrides: Partial<GitHubWebhookConfig> = {}): GitHubWebhookConfig {
	return {
		GITHUB_APP_CLIENT_ID: 'Iv23testapp',
		GITHUB_APP_INSTALLATION_ID: '1234',
		GITHUB_APP_PRIVATE_KEY: privateKey,
		REGISTRY_REPOSITORY_ID: '1424600475',
		GITHUB_WEBHOOK_SECRET: webhookSecret,
		...overrides,
	};
}

function payload(overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		action: 'requested',
		environment: 'registry',
		event: 'push',
		sha: 'a'.repeat(40),
		ref: 'master',
		deployment_callback_url:
			'https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/5678/deployment_protection_rule',
		deployment: null,
		pull_requests: [],
		repository: { id: 1424600475, full_name: 'kjanat/actionlint-registry' },
		installation: { id: 1234 },
		sender: { login: 'kjanat' },
		...overrides,
	};
}

function sign(body: string | Uint8Array, secret = webhookSecret): string {
	return `sha256=${createHmac('sha256', secret).update(body).digest('hex')}`;
}

function delivery(
	body: string | Uint8Array,
	event = 'deployment_protection_rule',
	signature: string | null = sign(body),
): Request {
	const headers = new Headers({ 'content-type': 'application/json', 'x-github-event': event });
	if (signature !== null) headers.set('x-hub-signature-256', signature);
	return new Request(endpoint, { method: 'POST', headers, body });
}

function grant(): Record<string, unknown> {
	return {
		token: installationToken,
		expires_at: new Date(Date.now() + 3600000).toISOString(),
		permissions: { deployments: 'write', metadata: 'read' },
		repositories: [{ id: 1424600475, full_name: 'kjanat/actionlint-registry' }],
	};
}

function countingFetcher(): { fetcher: GitHubFetch; requests: Request[] } {
	const requests: Request[] = [];
	return {
		requests,
		fetcher: async request => {
			requests.push(request);
			return requests.length === 1 ? Response.json(grant(), { status: 201 }) : new Response(null, { status: 204 });
		},
	};
}

describe('GitHub webhook signature verification', () => {
	test('It accepts the signature from the GitHub documentation example.', async () => {
		const { fetcher, requests } = countingFetcher();
		const response = await deliverAndProcessGitHubWebhook(
			delivery(
				'Hello, World!',
				'ping',
				'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17',
			),
			config({ GITHUB_WEBHOOK_SECRET: "It's a Secret to Everybody" }),
			fetcher,
		);
		expect(response.status).toBe(200);
		expect(await response.json()).toEqual({ status: 'ok' });
		expect(requests).toHaveLength(0);
	});

	test('It rejects missing, malformed and wrong signatures without a GitHub request.', async () => {
		const body = JSON.stringify(payload());
		const valid = sign(body);
		const signatures: Array<string | null> = [
			null,
			'',
			valid.slice('sha256='.length),
			valid.replace('sha256=', 'sha1='),
			valid.toUpperCase().replace('SHA256=', 'sha256='),
			`${valid}0`,
			valid.slice(0, -1),
			`${valid.slice(0, -1)}${valid.endsWith('0') ? '1' : '0'}`,
			sign(body, 'another secret'),
			sign(`${body} `),
			`${valid}, ${valid}`,
		];
		for (const signature of signatures) {
			const { fetcher, requests } = countingFetcher();
			const response = await deliverAndProcessGitHubWebhook(
				delivery(body, 'deployment_protection_rule', signature),
				config(),
				fetcher,
			);
			expect(response.status).toBe(401);
			expect(await response.json()).toEqual({ error: 'The webhook signature is missing or invalid.' });
			expect(requests).toHaveLength(0);
		}
	});

	test('It verifies the exact raw bytes of the body.', async () => {
		const compact = JSON.stringify(payload({ event: 'pull_request' }));
		const spaced = JSON.stringify(payload({ event: 'pull_request' }), null, 2);
		const { fetcher, requests } = countingFetcher();
		const response = await deliverAndProcessGitHubWebhook(
			delivery(spaced, 'deployment_protection_rule', sign(compact)),
			config(),
			fetcher,
		);
		expect(response.status).toBe(401);
		expect(requests).toHaveLength(0);
		const bytes = new TextEncoder().encode(spaced);
		const accepted = await deliverAndProcessGitHubWebhook(delivery(bytes), config(), fetcher);
		expect(accepted.status).toBe(200);
	});

	test('It refuses a body above 1 MiB with 413 and accepts a body of exactly 1 MiB.', async () => {
		const oversized = 'x'.repeat(maximumGitHubWebhookBodyBytes + 1);
		for (const signature of [sign(oversized), `sha256=${'0'.repeat(64)}`]) {
			const { fetcher, requests } = countingFetcher();
			const response = await deliverAndProcessGitHubWebhook(delivery(oversized, 'push', signature), config(), fetcher);
			expect(response.status).toBe(413);
			expect(await response.json()).toEqual({ error: 'The webhook body exceeds 1 MiB.' });
			expect(requests).toHaveLength(0);
		}
		const prefix = '{"zen":"';
		const exact = `${prefix}${'x'.repeat(maximumGitHubWebhookBodyBytes - prefix.length - 2)}"}`;
		expect(new TextEncoder().encode(exact).byteLength).toBe(maximumGitHubWebhookBodyBytes);
		const response = await deliverAndProcessGitHubWebhook(delivery(exact, 'push'), config());
		expect(response.status).toBe(202);
	});

	test('It refuses an oversized streamed body.', async () => {
		const chunk = new Uint8Array(65536);
		let sent = 0;
		const stream = new ReadableStream<Uint8Array>({
			pull(controller) {
				if (sent > maximumGitHubWebhookBodyBytes) {
					controller.close();
					return;
				}
				sent += chunk.byteLength;
				controller.enqueue(chunk);
			},
		});
		const request = new Request(endpoint, {
			method: 'POST',
			headers: { 'x-github-event': 'push', 'x-hub-signature-256': `sha256=${'0'.repeat(64)}` },
			body: stream,
		});
		const response = await deliverAndProcessGitHubWebhook(request, config());
		expect(response.status).toBe(413);
	});
});

describe('GitHub webhook events', () => {
	test('It reports a failed queue write so GitHub can redeliver the signed request.', async () => {
		const response = await handleGitHubWebhookDelivery(delivery(JSON.stringify(payload())), config(), async () => {
			throw new Error('Queue unavailable');
		});
		expect(response.status).toBe(503);
		expect(logs).toEqual([JSON.stringify({ event: 'deployment-review-enqueue-failed' })]);
	});

	test('It answers ping and ignores other events and actions without a GitHub request.', async () => {
		const cases: Array<[string, string, number, unknown]> = [
			['ping', JSON.stringify({ zen: 'Keep it logically awesome.', hook_id: 1 }), 200, { status: 'ok' }],
			['push', JSON.stringify(payload()), 202, { status: 'ignored' }],
			['workflow_run', JSON.stringify(payload()), 202, { status: 'ignored' }],
			['deployment', JSON.stringify(payload()), 202, { status: 'ignored' }],
			['deployment_protection_rule', JSON.stringify(payload({ action: 'created' })), 202, { status: 'ignored' }],
			['deployment_protection_rule', JSON.stringify(payload({ action: undefined })), 202, { status: 'ignored' }],
		];
		for (const [event, body, status, result] of cases) {
			const { fetcher, requests } = countingFetcher();
			const response = await deliverAndProcessGitHubWebhook(delivery(body, event), config(), fetcher);
			expect(response.status).toBe(status);
			expect(await response.json()).toEqual(result);
			expect(requests).toHaveLength(0);
		}
		const { fetcher, requests } = countingFetcher();
		const body = JSON.stringify(payload());
		const missingEvent = new Request(endpoint, {
			method: 'POST',
			headers: { 'x-hub-signature-256': sign(body) },
			body,
		});
		expect((await deliverAndProcessGitHubWebhook(missingEvent, config(), fetcher)).status).toBe(202);
		expect(requests).toHaveLength(0);
	});

	test('It refuses signed bodies that are not JSON objects.', async () => {
		for (const body of ['not JSON', '[]', 'null', '"text"', new Uint8Array([0xff, 0xfe])]) {
			const { fetcher, requests } = countingFetcher();
			const response = await deliverAndProcessGitHubWebhook(delivery(body), config(), fetcher);
			expect(response.status).toBe(400);
			expect(await response.json()).toEqual({ error: 'The webhook body is not a valid JSON object.' });
			expect(requests).toHaveLength(0);
		}
	});

	test('It refuses payloads for another installation, repository or callback without a GitHub request.', async () => {
		for (
			const overrides of [
				{ installation: { id: 99 } },
				{ repository: { id: 99, full_name: 'kjanat/actionlint-registry' } },
				{ repository: { id: 1424600475, full_name: 'attacker/actionlint-registry' } },
				{
					deployment_callback_url:
						'https://evil.example/repos/kjanat/actionlint-registry/actions/runs/5678/deployment_protection_rule',
				},
				{
					deployment_callback_url:
						'https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/5678/deployment_protection_rule/x',
				},
				{
					deployment_callback_url:
						'https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/x/deployment_protection_rule',
				},
			]
		) {
			const { fetcher, requests } = countingFetcher();
			const response = await deliverAndProcessGitHubWebhook(
				delivery(JSON.stringify(payload(overrides))),
				config(),
				fetcher,
			);
			expect(response.status).toBe(400);
			expect(await response.json()).toEqual({
				error: 'The deployment protection rule payload does not match the registry.',
			});
			expect(requests).toHaveLength(0);
		}
	});
});

describe('GitHub webhook deployment reviews', () => {
	test('It approves a trusted master run through the parsed run callback.', async () => {
		const { fetcher, requests } = countingFetcher();
		const response = await deliverAndProcessGitHubWebhook(delivery(JSON.stringify(payload())), config(), fetcher);
		expect(response.status).toBe(200);
		expect(await response.json()).toEqual({ status: 'reviewed', state: 'approved' });
		expect(requests).toHaveLength(2);
		const [tokenRequest, callback] = requests;
		expect(tokenRequest?.url).toBe('https://api.github.com/app/installations/1234/access_tokens');
		expect(await tokenRequest?.json()).toEqual({
			repository_ids: [1424600475],
			permissions: { deployments: 'write' },
		});
		expect(callback?.method).toBe('POST');
		expect(callback?.redirect).toBe('manual');
		expect(callback?.url).toBe(
			'https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/5678/deployment_protection_rule',
		);
		expect(Object.fromEntries(callback?.headers ?? [])).toEqual({
			authorization: `Bearer ${installationToken}`,
			accept: 'application/vnd.github+json',
			'content-type': 'application/json',
			'user-agent': 'actionlint-registry',
			'x-github-api-version': '2026-03-10',
		});
		expect(await callback?.json()).toEqual({
			environment_name: 'registry',
			state: 'approved',
			comment: 'The registry bot approved a push run on master.',
		});
		expect(logs).toEqual([
			JSON.stringify({ event: 'registry-deployment-review-succeeded', run: '5678', state: 'approved' }),
		]);
	});

	test('It sends a rejection for untrusted runs.', async () => {
		const cases: Array<[Record<string, unknown>, string, string]> = [
			[
				{ event: 'pull_request', ref: 'refs/pull/7/merge' },
				'registry',
				'The registry environment accepts runs on master only.',
			],
			[
				{ event: 'pull_request_target' },
				'registry',
				'The registry environment accepts push, schedule, workflow_dispatch runs only.',
			],
			[
				{ event: 'workflow_run' },
				'registry',
				'The registry environment accepts push, schedule, workflow_dispatch runs only.',
			],
			[
				{ environment: 'github-pages' },
				'github-pages',
				'The registry bot has no deployment policy for this environment.',
			],
		];
		for (const [overrides, environmentName, comment] of cases) {
			const { fetcher, requests } = countingFetcher();
			const response = await deliverAndProcessGitHubWebhook(
				delivery(JSON.stringify(payload(overrides))),
				config(),
				fetcher,
			);
			expect(response.status).toBe(200);
			expect(await response.json()).toEqual({ status: 'reviewed', state: 'rejected' });
			expect(requests).toHaveLength(2);
			expect(await requests[1]?.json()).toEqual({
				environment_name: environmentName,
				state: 'rejected',
				comment: `${comment} Received ref: ${overrides.ref ?? 'master'}.`,
			});
		}
	});

	test('It sends a rejection for every missing, malformed or oversized policy field.', async () => {
		for (const field of ['environment', 'event', 'ref']) {
			for (const value of [undefined, 42, '', 'contains\nnewline', 'x'.repeat(513)]) {
				const { fetcher, requests } = countingFetcher();
				const response = await deliverAndProcessGitHubWebhook(
					delivery(JSON.stringify(payload({ [field]: value }))),
					config(),
					fetcher,
				);
				expect(response.status).toBe(200);
				expect(await requests[1]?.json()).toEqual({
					environment_name: 'registry',
					state: 'rejected',
					comment: `The deployment request has a missing or invalid ${field}. Received ref: ${
						field === 'ref' ? '(missing or invalid)' : 'master'
					}.`,
				});
			}
		}
	});

	test('It escapes and bounds the received ref in rejections and failure logs.', async () => {
		const ref = `@name<bad>\`${'x'.repeat(200)}`;
		const expectedRef = `\\u{40}name\\u{3c}bad\\u{3e}\\u{60}${'x'.repeat(117)}…`;
		for (const status of [204, 500]) {
			const requests: Request[] = [];
			const response = await deliverAndProcessGitHubWebhook(
				delivery(JSON.stringify(payload({ ref }))),
				config(),
				async request => {
					requests.push(request);
					return requests.length === 1 ? Response.json(grant(), { status: 201 }) : new Response(null, { status });
				},
			);
			expect(response.status).toBe(status === 204 ? 200 : 502);
			expect(await requests[1]?.json()).toMatchObject({
				state: 'rejected',
				comment: `The registry environment accepts runs on master only. Received ref: ${expectedRef}.`,
			});
			expect(JSON.parse(logs.at(-1) ?? '{}').ref).toBe(expectedRef);
		}
	});

	for (const slowRequest of ['installation-token', 'deployment-review']) {
		test(`It returns 502 when the shared delivery deadline expires during the ${slowRequest} request.`, async () => {
			const deadline = new AbortController();
			const timeout = spyOn(AbortSignal, 'timeout').mockReturnValue(deadline.signal);
			const requests: Request[] = [];
			const response = await deliverAndProcessGitHubWebhook(
				delivery(JSON.stringify(payload())),
				config(),
				async request => {
					requests.push(request);
					if (slowRequest === 'deployment-review' && requests.length === 1) {
						return Response.json(grant(), { status: 201 });
					}
					deadline.abort();
					request.signal.throwIfAborted();
					return new Response(null, { status: 204 });
				},
			);
			expect(timeout.mock.calls).toEqual([[8000]]);
			expect(requests).toHaveLength(slowRequest === 'installation-token' ? 1 : 2);
			expect(requests.every(request => request.signal.aborted)).toBe(true);
			expect(response.status).toBe(502);
		});
	}

	test('It returns 502 for callback and token failures and keeps credentials and upstream text out of responses and logs.', async () => {
		const upstream = `upstream secret for Bearer ${installationToken}`;
		const fetchers: Array<[GitHubFetch, number]> = [
			[async () => Response.json({ message: upstream }, { status: 403 }), 1],
			[async () => {
				throw new Error(upstream);
			}, 1],
			[async () => Response.json({ ...grant(), permissions: { deployments: 'write', actions: 'write' } }), 1],
		];
		for (const status of [403, 404, 422, 500, 302]) {
			let calls = 0;
			fetchers.push([
				async () =>
					++calls === 1
						? Response.json(grant(), { status: 201 })
						: Response.json({ message: upstream }, { status, headers: { location: 'https://other.example/' } }),
				2,
			]);
		}
		let okCalls = 0;
		fetchers.push([
			async () => ++okCalls === 1 ? Response.json(grant(), { status: 201 }) : Response.json({ message: upstream }),
			2,
		]);
		let thrownCalls = 0;
		fetchers.push([
			async () => {
				if (++thrownCalls === 1) return Response.json(grant(), { status: 201 });
				throw new Error(upstream);
			},
			2,
		]);
		for (const [fetcher, expectedCalls] of fetchers) {
			logs = [];
			let calls = 0;
			const response = await deliverAndProcessGitHubWebhook(
				delivery(JSON.stringify(payload())),
				config(),
				async request => {
					calls++;
					return fetcher(request);
				},
			);
			const text = await response.text();
			expect(response.status).toBe(502);
			expect(JSON.parse(text)).toEqual({ error: 'GitHub did not accept the deployment review.' });
			expect(calls).toBe(expectedCalls);
			expect(logs).toHaveLength(1);
			for (const output of [text, ...logs]) {
				expect(output).not.toContain(installationToken);
				expect(output).not.toContain(webhookSecret);
				expect(output).not.toContain('upstream');
				expect(output).not.toContain('PRIVATE KEY');
			}
		}
	});
});

describe('GitHub webhook action-bump deployment reviews', () => {
	const commitSHA = 'a'.repeat(40);
	const contentsURL =
		`https://api.github.com/repos/kjanat/actionlint-registry/contents/.github/action-major-version?ref=${commitSHA}`;

	function actionBumpPayload(overrides: Record<string, unknown> = {}): Record<string, unknown> {
		return payload({ environment: 'action-bump', ...overrides });
	}

	async function grantForRequestedPermissions(tokenRequest: Request): Promise<Record<string, unknown>> {
		const body: unknown = await tokenRequest.clone().json();
		const requestedPermissions = body !== null && typeof body === 'object' && 'permissions' in body
				&& body.permissions !== null && typeof body.permissions === 'object'
			? Object.fromEntries(Object.entries(body.permissions))
			: {};
		return { ...grant(), permissions: { ...requestedPermissions, metadata: 'read' } };
	}

	function actionBumpFetcher(
		contents: () => Response | Promise<Response>,
	): { fetcher: GitHubFetch; requests: Request[] } {
		const requests: Request[] = [];
		return {
			requests,
			fetcher: async request => {
				requests.push(request);
				if (request.url === 'https://api.github.com/app/installations/1234/access_tokens') {
					return Response.json(await grantForRequestedPermissions(request), { status: 201 });
				}
				if (request.url === contentsURL) return contents();
				return new Response(null, { status: 204 });
			},
		};
	}

	function recordingActionBumpDeploymentReviewDependencies(
		embeddedActionMajorVersionOfDeployedWorker: number,
	): { dependencies: ActionBumpDeploymentReviewDependencies; holds: PendingActionBumpDeploymentReviewHold[] } {
		const holds: PendingActionBumpDeploymentReviewHold[] = [];
		return {
			holds,
			dependencies: {
				embeddedActionMajorVersionOfDeployedWorker,
				holdPendingActionBumpDeploymentReview: async hold => {
					holds.push(hold);
				},
			},
		};
	}

	async function callbackBody(requests: Request[]): Promise<unknown> {
		const callback = requests.find(request => request.url.endsWith('/deployment_protection_rule'));
		return callback?.json();
	}

	const approvalCases: Array<[number, string, number]> = [
		[1, '1\n', 1],
		[2, '1\n', 1],
		[3, '2', 2],
	];
	for (
		const [embeddedActionMajorVersionOfDeployedWorker, fileContents, requiredActionMajorVersionOfRun] of approvalCases
	) {
		test(`It approves an action-bump run needing v${requiredActionMajorVersionOfRun} when the deployed worker serves v${embeddedActionMajorVersionOfDeployedWorker}.`, async () => {
			const { fetcher, requests } = actionBumpFetcher(() => new Response(fileContents));
			const { dependencies, holds } = recordingActionBumpDeploymentReviewDependencies(
				embeddedActionMajorVersionOfDeployedWorker,
			);
			const response = await deliverAndProcessGitHubWebhook(
				delivery(JSON.stringify(actionBumpPayload())),
				config(),
				fetcher,
				dependencies,
			);
			expect(response.status).toBe(200);
			expect(await response.json()).toEqual({ status: 'reviewed', state: 'approved' });
			expect(requests.map(request => request.url)).toEqual([
				'https://api.github.com/app/installations/1234/access_tokens',
				contentsURL,
				'https://api.github.com/app/installations/1234/access_tokens',
				'https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/5678/deployment_protection_rule',
			]);
			expect(await requests[0]?.json()).toEqual({ repository_ids: [1424600475], permissions: { contents: 'read' } });
			expect(await requests[2]?.json()).toEqual({
				repository_ids: [1424600475],
				permissions: { deployments: 'write' },
			});
			expect(await callbackBody(requests)).toEqual({
				environment_name: 'action-bump',
				state: 'approved',
				comment: `The registry bot approved action major version ${requiredActionMajorVersionOfRun}. `
					+ `The deployed registry worker serves action major version ${embeddedActionMajorVersionOfDeployedWorker}.`,
			});
			expect(holds).toEqual([]);
		});
	}

	test('It holds an action-bump run needing a newer action major version than the deployed worker serves.', async () => {
		const { fetcher, requests } = actionBumpFetcher(() => new Response('2\n'));
		const { dependencies, holds } = recordingActionBumpDeploymentReviewDependencies(1);
		const before = Math.floor(Date.now() / 1000);
		const response = await deliverAndProcessGitHubWebhook(
			delivery(JSON.stringify(actionBumpPayload())),
			config(),
			fetcher,
			dependencies,
		);
		const after = Math.floor(Date.now() / 1000);
		expect(response.status).toBe(202);
		expect(await response.json()).toEqual({ status: 'held' });
		expect(requests.map(request => request.url)).toEqual([
			'https://api.github.com/app/installations/1234/access_tokens',
			contentsURL,
		]);
		expect(holds).toHaveLength(1);
		expect(holds[0]?.workflowRunID).toBe('5678');
		expect(holds[0]?.requiredActionMajorVersionOfRun).toBe(2);
		expect(holds[0]?.holdDeadlineEpochSeconds).toBeGreaterThanOrEqual(before + 1800);
		expect(holds[0]?.holdDeadlineEpochSeconds).toBeLessThanOrEqual(after + 1800);
		expect(logs).toEqual([
			JSON.stringify({
				event: 'action-bump-deployment-review-held',
				run: '5678',
				requiredActionMajorVersionOfRun: 2,
				embeddedActionMajorVersionOfDeployedWorker: 1,
			}),
		]);
	});

	test('It rejects an action-bump run whose commit has a missing or invalid action major version file.', async () => {
		const invalidFiles: Array<() => Response> = [
			() => Response.json({ message: 'Not Found' }, { status: 404 }),
			() => new Response('v2\n'),
			() => new Response('0\n'),
			() => new Response(''),
		];
		for (const contents of invalidFiles) {
			const { fetcher, requests } = actionBumpFetcher(contents);
			const { dependencies, holds } = recordingActionBumpDeploymentReviewDependencies(1);
			const response = await deliverAndProcessGitHubWebhook(
				delivery(JSON.stringify(actionBumpPayload())),
				config(),
				fetcher,
				dependencies,
			);
			expect(response.status).toBe(200);
			expect(await response.json()).toEqual({ status: 'reviewed', state: 'rejected' });
			expect(await callbackBody(requests)).toEqual({
				environment_name: 'action-bump',
				state: 'rejected',
				comment: `The commit ${commitSHA} has no valid .github/action-major-version. Received ref: master.`,
			});
			expect(holds).toEqual([]);
		}
	});

	test('It returns a retryable failure when the action major version file cannot be read.', async () => {
		const { fetcher, requests } = actionBumpFetcher(() => Response.json({ message: 'upstream' }, { status: 500 }));
		const { dependencies, holds } = recordingActionBumpDeploymentReviewDependencies(1);
		const response = await deliverAndProcessGitHubWebhook(
			delivery(JSON.stringify(actionBumpPayload())),
			config(),
			fetcher,
			dependencies,
		);
		expect(response.status).toBe(503);
		expect(await callbackBody(requests)).toBeUndefined();
		expect(holds).toEqual([]);
		expect(logs[0]).toBe(JSON.stringify({
			event: 'action-bump-version-lookup-failed',
			run: '5678',
			failure: { code: 'http-error', stage: 'action-major-version-file-lookup', status: 500 },
		}));
	});

	test('It rejects an action-bump run with a missing or malformed sha before reading the version file.', async () => {
		for (const sha of [undefined, '', 'A'.repeat(40), 'a'.repeat(39), 42]) {
			const { fetcher, requests } = actionBumpFetcher(() => new Response('1\n'));
			const response = await deliverAndProcessGitHubWebhook(
				delivery(JSON.stringify(actionBumpPayload({ sha }))),
				config(),
				fetcher,
				recordingActionBumpDeploymentReviewDependencies(1).dependencies,
			);
			expect(response.status).toBe(200);
			expect(requests.some(request => request.url.includes('/contents/'))).toBe(false);
			expect(await callbackBody(requests)).toEqual({
				environment_name: 'action-bump',
				state: 'rejected',
				comment: 'The deployment request has a missing or invalid sha. Received ref: master.',
			});
		}
	});

	test('It returns a retryable failure when the hold cannot be stored.', async () => {
		const { fetcher, requests } = actionBumpFetcher(() => new Response('2\n'));
		const response = await deliverAndProcessGitHubWebhook(
			delivery(JSON.stringify(actionBumpPayload())),
			config(),
			fetcher,
			{
				embeddedActionMajorVersionOfDeployedWorker: 1,
				holdPendingActionBumpDeploymentReview: async () => {
					throw new Error('The Durable Object is unavailable.');
				},
			},
		);
		expect(response.status).toBe(503);
		expect(await callbackBody(requests)).toBeUndefined();
	});

	test('It rejects action-bump runs outside the trusted events and ref without reading the version file.', async () => {
		const cases: Array<[Record<string, unknown>, string]> = [
			[{ event: 'schedule' }, 'The action-bump environment accepts push, workflow_dispatch runs only.'],
			[{ ref: 'refs/heads/master' }, 'The action-bump environment accepts runs on master only.'],
			[{ ref: 'feature' }, 'The action-bump environment accepts runs on master only.'],
		];
		for (const [overrides, comment] of cases) {
			const { fetcher, requests } = actionBumpFetcher(() => new Response('1\n'));
			const response = await deliverAndProcessGitHubWebhook(
				delivery(JSON.stringify(actionBumpPayload(overrides))),
				config(),
				fetcher,
				recordingActionBumpDeploymentReviewDependencies(1).dependencies,
			);
			expect(response.status).toBe(200);
			expect(requests.some(request => request.url.includes('/contents/'))).toBe(false);
			expect(await callbackBody(requests)).toEqual({
				environment_name: 'action-bump',
				state: 'rejected',
				comment: `${comment} Received ref: ${overrides.ref ?? 'master'}.`,
			});
		}
	});
});

describe('GitHub webhook configuration', () => {
	test('It returns 503 for missing or malformed configuration before reading the delivery.', async () => {
		for (
			const overrides of [
				{ GITHUB_WEBHOOK_SECRET: '' },
				{ GITHUB_APP_INSTALLATION_ID: '' },
				{ GITHUB_APP_INSTALLATION_ID: '1234/other' },
				{ GITHUB_APP_CLIENT_ID: 'bad\nissuer' },
				{ REGISTRY_REPOSITORY_ID: '99' },
			]
		) {
			const { fetcher, requests } = countingFetcher();
			const response = await deliverAndProcessGitHubWebhook(
				delivery(JSON.stringify(payload())),
				config(overrides),
				fetcher,
			);
			expect(response.status).toBe(503);
			expect(await response.json()).toEqual({ error: 'The GitHub webhook handler is not configured correctly.' });
			expect(requests).toHaveLength(0);
		}
		for (const missing of ['GITHUB_WEBHOOK_SECRET', 'GITHUB_APP_INSTALLATION_ID', 'REGISTRY_REPOSITORY_ID']) {
			const { fetcher, requests } = countingFetcher();
			const unconfigured = config();
			Reflect.deleteProperty(unconfigured, missing);
			const response = await deliverAndProcessGitHubWebhook(delivery(JSON.stringify(payload())), unconfigured, fetcher);
			expect(response.status).toBe(503);
			expect(requests).toHaveLength(0);
		}
	});

	test('It returns 503 when the private key cannot sign and keeps the key out of the response.', async () => {
		const { fetcher, requests } = countingFetcher();
		const response = await deliverAndProcessGitHubWebhook(
			delivery(JSON.stringify(payload())),
			config({ GITHUB_APP_PRIVATE_KEY: 'secret private key material' }),
			fetcher,
		);
		const text = await response.text();
		expect(response.status).toBe(503);
		expect(JSON.parse(text)).toEqual({ error: 'The GitHub webhook handler is not configured correctly.' });
		expect(text).not.toContain('secret');
		expect(logs.join('\n')).not.toContain('secret');
		expect(requests).toHaveLength(0);
	});
});
