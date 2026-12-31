import { beforeAll, describe, expect, spyOn, test } from 'bun:test';
import { createPrivateKey } from 'node:crypto';
import { exportPKCS8, exportSPKI, generateKeyPair, importSPKI, jwtVerify } from 'jose';
import type { DeploymentProtectionRuleReview, GitHubAppConfig, GitHubFetch } from '#github-app';
import {
	ActionMajorVersionFileAtCommitLookupFailure,
	DeploymentProtectionRuleReviewFailure,
	dispatchAdmission,
	readActionMajorVersionFileAtCommit,
	submitDeploymentProtectionRuleReview,
} from '#github-app';

let privateKey = '';
let githubPrivateKey = '';
let publicKey = '';

beforeAll(async () => {
	const pair = await generateKeyPair('RS256', { extractable: true });
	privateKey = await exportPKCS8(pair.privateKey);
	publicKey = await exportSPKI(pair.publicKey);
	githubPrivateKey = createPrivateKey(privateKey).export({ format: 'pem', type: 'pkcs1' }).toString();
});

function config(key = privateKey): GitHubAppConfig {
	return {
		GITHUB_APP_CLIENT_ID: 'Iv23testapp',
		GITHUB_APP_INSTALLATION_ID: '1234',
		GITHUB_APP_PRIVATE_KEY: key,
		REGISTRY_REPOSITORY_ID: '1424600475',
	};
}

function grant(): Record<string, unknown> {
	return {
		token: 'ghs_test_installation_token',
		expires_at: new Date(Date.now() + 3600000).toISOString(),
		permissions: { actions: 'write', metadata: 'read' },
		repositories: [{ id: 1424600475, full_name: 'kjanat/actionlint-registry' }],
	};
}

describe('GitHub App dispatch', () => {
	for (const format of ['pkcs1', 'pkcs8']) {
		test(`It signs with a ${format} private key and requests a scoped installation token.`, async () => {
			const requests: Request[] = [];
			const fetcher: GitHubFetch = async request => {
				requests.push(request);
				if (requests.length === 1) {
					expect(request.url).toBe('https://api.github.com/app/installations/1234/access_tokens');
					expect(await request.json()).toEqual({
						repository_ids: [1424600475],
						permissions: { actions: 'write' },
					});
					const authorization = request.headers.get('authorization');
					if (!authorization?.startsWith('Bearer ')) throw new Error('The App JWT is missing.');
					const verified = await jwtVerify(authorization.slice(7), await importSPKI(publicKey, 'RS256'), {
						algorithms: ['RS256'],
						issuer: 'Iv23testapp',
					});
					expect(verified.payload.exp).toBeGreaterThan(Math.floor(Date.now() / 1000));
					expect(request.redirect).toBe('manual');
					expect(request.headers.get('x-github-api-version')).toBe('2026-03-10');
					return Response.json(grant(), { status: 201 });
				}
				expect(request.url).toBe(
					'https://api.github.com/repos/kjanat/actionlint-registry/actions/workflows/admission.yml/dispatches',
				);
				expect(request.headers.get('authorization')).toBe('Bearer ghs_test_installation_token');
				expect(request.redirect).toBe('manual');
				expect(await request.json()).toEqual({ ref: 'master' });
				return Response.json({ workflow_run_id: 5678 });
			};
			const result = await dispatchAdmission(
				config(format === 'pkcs1' ? githubPrivateKey : privateKey),
				fetcher,
			);
			expect(result).toEqual({ runID: '5678' });
			expect(requests).toHaveLength(2);
		});
	}

	test('It forwards opaque stateless bearer tokens unchanged.', async () => {
		const token = `ghs_123_${'a'.repeat(600)}.payload-with_punctuation.signature`;
		let calls = 0;
		const result = await dispatchAdmission(config(), async request => {
			if (++calls === 1) return Response.json({ ...grant(), token });
			expect(request.headers.get('authorization')).toBe(`Bearer ${token}`);
			return Response.json({ workflow_run_id: 5678 });
		});
		expect(result).toEqual({ runID: '5678' });
		expect(calls).toBe(2);
	});

	test('It rejects empty, unsafe or oversized bearer credentials before dispatch.', async () => {
		for (const token of ['', 'with space', 'with\ttab', 'with\r\nnewline', 'unicode-é', 'a'.repeat(8193)]) {
			let calls = 0;
			await expect(
				dispatchAdmission(config(), async () => {
					calls++;
					return Response.json({ ...grant(), token });
				}),
			).rejects.toMatchObject({
				details: { code: 'invalid', stage: 'installation-grant', reason: 'token-format' },
			});
			expect(calls).toBe(1);
		}
	});

	test('It gives each admission request its own ten-second timeout.', async () => {
		using timeout = spyOn(AbortSignal, 'timeout').mockImplementation(() => new AbortController().signal);
		let calls = 0;
		await dispatchAdmission(config(), async () =>
			++calls === 1
				? Response.json(grant(), { status: 201 })
				: new Response(null, { status: 204 }));
		expect(timeout.mock.calls).toEqual([[10000], [10000]]);
	});

	test('It accepts a legacy dispatch response without a run ID.', async () => {
		let calls = 0;
		const result = await dispatchAdmission(config(), async () =>
			++calls === 1
				? Response.json(grant(), { status: 201 })
				: new Response(null, { status: 204 }));
		expect(result).toEqual({ runID: null });
	});

	test('It rejects redirects at either GitHub request without following them.', async () => {
		for (const redirectAt of [1, 2]) {
			let calls = 0;
			await expect(
				dispatchAdmission(config(), async request => {
					expect(request.redirect).toBe('manual');
					return ++calls === redirectAt
						? new Response(null, { status: 302, headers: { location: 'https://other.example/' } })
						: Response.json(grant(), { status: 201 });
				}),
			).rejects.toMatchObject({
				details: {
					code: 'http-error',
					stage: redirectAt === 1 ? 'installation-token' : 'workflow-dispatch',
					status: 302,
				},
			});
			expect(calls).toBe(redirectAt);
		}
	});

	test('It distinguishes configuration, signing and GitHub HTTP failures without exposing their inputs.', async () => {
		await expect(dispatchAdmission({ ...config(), GITHUB_APP_CLIENT_ID: 'secret\nissuer' }))
			.rejects.toMatchObject({ details: { code: 'invalid', stage: 'configuration' } });
		await expect(dispatchAdmission(config('secret private key')))
			.rejects.toMatchObject({ details: { code: 'invalid', stage: 'signing' } });
		for (const failAt of [1, 2]) {
			let calls = 0;
			try {
				await dispatchAdmission(config(), async () =>
					++calls === failAt
						? Response.json({ message: 'secret token and signed URL' }, { status: 403 })
						: Response.json(grant(), { status: 201 }));
				throw new Error('Dispatch unexpectedly succeeded.');
			} catch (error) {
				expect(error).toMatchObject({
					details: {
						code: 'http-error',
						stage: failAt === 1 ? 'installation-token' : 'workflow-dispatch',
						status: 403,
					},
				});
				expect(JSON.stringify(error)).not.toContain('secret');
				expect(error).not.toHaveProperty('cause');
			}
			expect(calls).toBe(failAt);
		}
	});

	test('It classifies invalid grants separately and never dispatches with their tokens.', async () => {
		let calls = 0;
		await expect(
			dispatchAdmission(config(), async () => {
				calls++;
				return Response.json({ ...grant(), permissions: { actions: 'write', contents: 'write' } });
			}),
		).rejects.toMatchObject({ details: { code: 'invalid', stage: 'installation-grant' } });
		expect(calls).toBe(1);
	});

	test('It discards network error messages and does not treat status zero as an HTTP failure.', async () => {
		await expect(
			dispatchAdmission(config(), async () => {
				throw new Error('secret request URL and token');
			}),
		).rejects.toMatchObject({ details: { code: 'request-failed', stage: 'installation-token' } });
		await expect(dispatchAdmission(config(), async () => Response.error()))
			.rejects.toMatchObject({ details: { code: 'invalid', stage: 'installation-token' } });
	});

	test('It refuses invalid configuration and malformed keys before making requests.', async () => {
		for (
			const input of [
				{ ...config(), REGISTRY_REPOSITORY_ID: '99' },
				{ ...config(), GITHUB_APP_INSTALLATION_ID: '1234/other' },
				{ ...config(), GITHUB_APP_CLIENT_ID: 'bad\nissuer' },
				config('-----BEGIN RSA PRIVATE KEY-----\nYWJj\n-----END RSA PRIVATE KEY-----'),
				config(`${privateKey}\nUnexpected material`),
				config('x'.repeat(16385)),
			]
		) {
			let calls = 0;
			await expect(
				dispatchAdmission(input, async () => {
					calls++;
					return Response.json({});
				}),
			).rejects.toThrow('The GitHub App could not dispatch registry validation.');
			expect(calls).toBe(0);
		}
	});

	test('It classifies a missing App binding as a configuration failure before signing.', async () => {
		for (const binding of ['GITHUB_APP_CLIENT_ID', 'GITHUB_APP_INSTALLATION_ID']) {
			const input = config();
			Reflect.deleteProperty(input, binding);
			let calls = 0;
			await expect(
				dispatchAdmission(input, async () => {
					calls++;
					return Response.json({});
				}),
			).rejects.toMatchObject({ details: { code: 'invalid', stage: 'configuration' } });
			expect(calls).toBe(0);
		}
	});

	test('It refuses installation tokens with extra permissions or a different repository.', async () => {
		for (
			const response of [
				{ ...grant(), permissions: { actions: 'read' } },
				{ ...grant(), permissions: { actions: 'write', contents: 'write' } },
				{ ...grant(), permissions: { actions: 'write', metadata: 'write' } },
				{ ...grant(), repositories: [] },
				{ ...grant(), repositories: [{ id: 99, full_name: 'kjanat/actionlint-registry' }] },
				{ ...grant(), repositories: [{ id: 1424600475, full_name: 'attacker/registry' }] },
				{ ...grant(), expires_at: new Date(0).toISOString() },
				{ ...grant(), token: 'secret\nheader' },
			]
		) {
			let calls = 0;
			await expect(
				dispatchAdmission(config(), async () => {
					calls++;
					return Response.json(response, { status: 201 });
				}),
			).rejects.toThrow('The GitHub App could not dispatch registry validation.');
			expect(calls).toBe(1);
		}
	});

	test('It reports only a fixed classification for malformed installation grants.', async () => {
		const cases = [
			{ response: { ...grant(), permissions: { actions: 'read' } }, reason: 'permissions' },
			{ response: { ...grant(), repositories: [] }, reason: 'repositories-count' },
			{ response: { ...grant(), repositories: [{ id: 99 }] }, reason: 'repository-identity' },
			{ response: { ...grant(), token: 'secret\ninvalid' }, reason: 'token-format' },
			{ response: { ...grant(), expires_at: 'secret-invalid-date' }, reason: 'expiry' },
		];
		for (const item of cases) {
			await expect(dispatchAdmission(config(), async () => Response.json(item.response)))
				.rejects.toMatchObject({
					details: { code: 'invalid', stage: 'installation-grant', reason: item.reason },
				});
		}
	});

	test('It bounds response bodies and does not expose upstream credentials or errors.', async () => {
		for (
			const fetcher of [
				async () => Response.json({ message: 'ghs_secret' }, { status: 403 }),
				async () => new Response('x'.repeat(65537)),
				async () => new Response('not JSON'),
				async () => {
					throw new Error('Network failure for Bearer ghs_secret and PRIVATE KEY.');
				},
				async () => {
					throw new DOMException('The request timed out.', 'TimeoutError');
				},
			]
		) {
			await expect(dispatchAdmission(config(), fetcher)).rejects.toThrow(
				'The GitHub App could not dispatch registry validation.',
			);
		}
	});

	test('It rejects invalid workflow run identities and unexpected dispatch responses.', async () => {
		for (
			const response of [
				Response.json({ workflow_run_id: -1 }),
				Response.json({ workflow_run_id: '123' }),
				Response.json({ workflow_run_id: Number.MAX_SAFE_INTEGER + 1 }),
				Response.json({ workflow_run_id: 1 }, { status: 201 }),
			]
		) {
			let calls = 0;
			await expect(
				dispatchAdmission(config(), async () =>
					++calls === 1
						? Response.json(grant(), { status: 201 })
						: response),
			).rejects.toThrow('The GitHub App could not dispatch registry validation.');
		}
	});
});

describe('GitHub App deployment protection rule review', () => {
	const review: DeploymentProtectionRuleReview = {
		workflowRunID: '5678',
		environmentName: 'registry',
		state: 'approved',
		comment: 'The registry bot approved a push run on master.',
	};

	function deploymentsGrant(): Record<string, unknown> {
		return { ...grant(), permissions: { deployments: 'write', metadata: 'read' } };
	}

	test('It requests a deployments token and posts the review to the run callback.', async () => {
		const requests: Request[] = [];
		await submitDeploymentProtectionRuleReview(config(githubPrivateKey), review, async request => {
			requests.push(request);
			expect(request.method).toBe('POST');
			expect(request.redirect).toBe('manual');
			expect(request.headers.get('x-github-api-version')).toBe('2026-03-10');
			if (requests.length === 1) {
				expect(request.url).toBe('https://api.github.com/app/installations/1234/access_tokens');
				expect(await request.json()).toEqual({
					repository_ids: [1424600475],
					permissions: { deployments: 'write' },
				});
				return Response.json(deploymentsGrant(), { status: 201 });
			}
			expect(request.url).toBe(
				'https://api.github.com/repos/kjanat/actionlint-registry/actions/runs/5678/deployment_protection_rule',
			);
			expect(request.headers.get('authorization')).toBe('Bearer ghs_test_installation_token');
			expect(request.headers.get('accept')).toBe('application/vnd.github+json');
			expect(request.headers.get('content-type')).toBe('application/json');
			expect(request.headers.get('user-agent')).toBe('actionlint-registry');
			expect(await request.json()).toEqual({
				environment_name: 'registry',
				state: 'approved',
				comment: 'The registry bot approved a push run on master.',
			});
			return new Response(null, { status: 204 });
		});
		expect(requests).toHaveLength(2);
	});

	test('It refuses deployments grants with other permissions or repositories before the callback.', async () => {
		const cases: Array<{ response: Record<string, unknown>; reason: string }> = [
			{ response: { ...grant(), permissions: { actions: 'write', metadata: 'read' } }, reason: 'permissions' },
			{ response: { ...grant(), permissions: { deployments: 'read' } }, reason: 'permissions' },
			{ response: { ...grant(), permissions: { deployments: 'write', actions: 'write' } }, reason: 'permissions' },
			{ response: { ...grant(), permissions: { deployments: 'write', contents: 'read' } }, reason: 'permissions' },
			{ response: { ...grant(), permissions: { deployments: 'write', metadata: 'write' } }, reason: 'permissions' },
			{ response: { ...grant(), permissions: { deployments: 'write', toString: 'read' } }, reason: 'permissions' },
			{ response: { ...deploymentsGrant(), repositories: [] }, reason: 'repositories-count' },
			{
				response: {
					...deploymentsGrant(),
					repositories: [
						{ id: 1424600475, full_name: 'kjanat/actionlint-registry' },
						{ id: 99, full_name: 'kjanat/other' },
					],
				},
				reason: 'repositories-count',
			},
			{
				response: { ...deploymentsGrant(), repositories: [{ id: 99, full_name: 'kjanat/actionlint-registry' }] },
				reason: 'repository-identity',
			},
			{
				response: { ...deploymentsGrant(), repositories: [{ id: 1424600475, full_name: 'attacker/registry' }] },
				reason: 'repository-identity',
			},
			{ response: { ...deploymentsGrant(), token: 'secret\nheader' }, reason: 'token-format' },
			{ response: { ...deploymentsGrant(), expires_at: new Date(Date.now() + 29000).toISOString() }, reason: 'expiry' },
		];
		for (const item of cases) {
			let calls = 0;
			await expect(
				submitDeploymentProtectionRuleReview(config(), review, async () => {
					calls++;
					return Response.json(item.response, { status: 201 });
				}),
			).rejects.toMatchObject({
				details: { code: 'invalid', stage: 'installation-grant', reason: item.reason },
			});
			expect(calls).toBe(1);
		}
	});

	test('It classifies callback failures without exposing upstream text or the token.', async () => {
		const callbacks: Array<[() => Response | Promise<Response>, Record<string, unknown>]> = [
			[
				() => Response.json({ message: 'secret upstream ghs_test_installation_token' }, { status: 422 }),
				{ code: 'http-error', stage: 'deployment-protection-rule-review', status: 422 },
			],
			[
				() => new Response(null, { status: 302, headers: { location: 'https://other.example/' } }),
				{ code: 'http-error', stage: 'deployment-protection-rule-review', status: 302 },
			],
			[
				() => Response.json({ message: 'secret upstream' }),
				{ code: 'invalid', stage: 'deployment-protection-rule-review' },
			],
			[
				() => {
					throw new Error('secret network failure for Bearer ghs_test_installation_token');
				},
				{ code: 'request-failed', stage: 'deployment-protection-rule-review' },
			],
		];
		for (const [callback, details] of callbacks) {
			let calls = 0;
			try {
				await submitDeploymentProtectionRuleReview(
					config(),
					review,
					async () => ++calls === 1 ? Response.json(deploymentsGrant(), { status: 201 }) : callback(),
				);
				throw new Error('The review unexpectedly succeeded.');
			} catch (error) {
				expect(error).toBeInstanceOf(DeploymentProtectionRuleReviewFailure);
				expect(error).toMatchObject({ details });
				expect(error).not.toHaveProperty('cause');
				expect(JSON.stringify(error)).not.toContain('secret');
				expect(JSON.stringify(error)).not.toContain('ghs_');
				expect(String(error)).toBe(
					'DeploymentProtectionRuleReviewFailure: The GitHub App could not review the deployment.',
				);
			}
			expect(calls).toBe(2);
		}
	});

	test('It refuses an invalid run ID or configuration before any GitHub request.', async () => {
		const cases: Array<[GitHubAppConfig, DeploymentProtectionRuleReview, string]> = [
			[config(), { ...review, workflowRunID: '../../../app' }, 'deployment-protection-rule-review'],
			[config(), { ...review, workflowRunID: '0' }, 'deployment-protection-rule-review'],
			[{ ...config(), REGISTRY_REPOSITORY_ID: '99' }, review, 'configuration'],
			[config('secret private key'), review, 'signing'],
		];
		for (const [input, item, stage] of cases) {
			let calls = 0;
			await expect(
				submitDeploymentProtectionRuleReview(input, item, async () => {
					calls++;
					return Response.json({});
				}),
			).rejects.toMatchObject({ details: { code: 'invalid', stage } });
			expect(calls).toBe(0);
		}
	});
});

describe('GitHub App action major version file lookup', () => {
	const commitSHA = 'b'.repeat(40);
	const contentsURL =
		`https://api.github.com/repos/kjanat/actionlint-registry/contents/.github/action-major-version?ref=${commitSHA}`;

	function contentsGrant(): Record<string, unknown> {
		return { ...grant(), permissions: { contents: 'read', metadata: 'read' } };
	}

	function lookupFetcher(contents: () => Response | Promise<Response>): { fetcher: GitHubFetch; requests: Request[] } {
		const requests: Request[] = [];
		return {
			requests,
			fetcher: async request => {
				requests.push(request);
				return requests.length === 1 ? Response.json(contentsGrant(), { status: 201 }) : contents();
			},
		};
	}

	test('It requests a contents token and reads the raw file at the commit.', async () => {
		const { fetcher, requests } = lookupFetcher(() => new Response('2\n'));
		expect(await readActionMajorVersionFileAtCommit(config(), commitSHA, fetcher)).toEqual({
			kind: 'present',
			fileContents: '2\n',
		});
		expect(requests).toHaveLength(2);
		const [tokenRequest, contentsRequest] = requests;
		expect(await tokenRequest?.json()).toEqual({
			repository_ids: [1424600475],
			permissions: { contents: 'read' },
		});
		expect(contentsRequest?.method).toBe('GET');
		expect(contentsRequest?.redirect).toBe('manual');
		expect(contentsRequest?.url).toBe(contentsURL);
		expect(Object.fromEntries(contentsRequest?.headers ?? [])).toEqual({
			authorization: 'Bearer ghs_test_installation_token',
			accept: 'application/vnd.github.raw+json',
			'user-agent': 'actionlint-registry',
			'x-github-api-version': '2026-03-10',
		});
	});

	test('It reports an absent file for a 404 response.', async () => {
		const { fetcher } = lookupFetcher(() => Response.json({ message: 'Not Found' }, { status: 404 }));
		expect(await readActionMajorVersionFileAtCommit(config(), commitSHA, fetcher)).toEqual({ kind: 'absent' });
	});

	test('It classifies lookup failures without exposing upstream text or the token.', async () => {
		const failures: Array<[() => Response | Promise<Response>, Record<string, unknown>]> = [
			[
				() => Response.json({ message: 'secret upstream ghs_test_installation_token' }, { status: 500 }),
				{ code: 'http-error', stage: 'action-major-version-file-lookup', status: 500 },
			],
			[
				() => new Response(null, { status: 302, headers: { location: 'https://other.example/' } }),
				{ code: 'http-error', stage: 'action-major-version-file-lookup', status: 302 },
			],
			[
				() => {
					throw new Error('secret network failure for Bearer ghs_test_installation_token');
				},
				{ code: 'request-failed', stage: 'action-major-version-file-lookup' },
			],
			[() => new Response('1'.repeat(65)), { code: 'invalid', stage: 'action-major-version-file-response' }],
			[() => new Response(new Uint8Array([0xff])), { code: 'invalid', stage: 'action-major-version-file-response' }],
		];
		for (const [contents, details] of failures) {
			const { fetcher, requests } = lookupFetcher(contents);
			try {
				await readActionMajorVersionFileAtCommit(config(), commitSHA, fetcher);
				throw new Error('The lookup unexpectedly succeeded.');
			} catch (error) {
				expect(error).toBeInstanceOf(ActionMajorVersionFileAtCommitLookupFailure);
				expect(error).toMatchObject({ details });
				expect(JSON.stringify(error)).not.toContain('secret');
				expect(JSON.stringify(error)).not.toContain('ghs_');
			}
			expect(requests).toHaveLength(2);
		}
	});

	test('It accepts a file of exactly 64 bytes.', async () => {
		const { fetcher } = lookupFetcher(() => new Response('1'.repeat(64)));
		expect(await readActionMajorVersionFileAtCommit(config(), commitSHA, fetcher)).toEqual({
			kind: 'present',
			fileContents: '1'.repeat(64),
		});
	});

	test('It refuses contents grants with other permissions before the lookup.', async () => {
		for (const permissions of [{ contents: 'write', metadata: 'read' }, { contents: 'read', deployments: 'write' }]) {
			let calls = 0;
			await expect(readActionMajorVersionFileAtCommit(config(), commitSHA, async () => {
				calls++;
				return Response.json({ ...grant(), permissions }, { status: 201 });
			})).rejects.toMatchObject({
				details: { code: 'invalid', stage: 'installation-grant', reason: 'permissions' },
			});
			expect(calls).toBe(1);
		}
	});

	test('It refuses a malformed commit SHA before any GitHub request.', async () => {
		for (const malformedCommitSHA of ['', 'b'.repeat(39), 'B'.repeat(40), `${'b'.repeat(40)}&ref=main`, '../x']) {
			let calls = 0;
			await expect(readActionMajorVersionFileAtCommit(config(), malformedCommitSHA, async () => {
				calls++;
				return Response.json({});
			})).rejects.toMatchObject({ details: { code: 'invalid', stage: 'action-major-version-file-lookup' } });
			expect(calls).toBe(0);
		}
	});
});
