import { describe, expect, test } from 'bun:test';
import type { JWTPayload, JWTVerifyGetKey } from 'jose';
import { generateKeyPair, SignJWT } from 'jose';
import { consumer, githubIssuer, gitlabIssuer, publisher, verify } from '#auth';
import { resolvePublisherDefaultBranch } from '#github-publisher-repository';
import { errorResponse } from '#http';
import type { AuthErrorCode } from '#model';
import { HttpError, submission } from '#model';
import { gitDiscovery, gitHead, packet } from './git-protocol-fixture';

const origin = 'https://registry.actionlint.kjanat.dev';
const s = submission({
	schema_version: 1,
	provider: 'github',
	repository: 'acme/plugin',
	tag: 'v1',
	asset: 'plugin.wasm',
	sha256: 'a'.repeat(64),
	kind: 'core',
});
const gh: JWTPayload = {
	iss: githubIssuer,
	sub: 'repo:acme/plugin:ref:refs/tags/v1',
	repository: 'acme/plugin',
	repository_id: '10',
	repository_owner_id: '20',
	repository_visibility: 'public',
	ref: 'refs/tags/v1',
	ref_type: 'tag',
	event_name: 'push',
	sha: 'a'.repeat(40),
	workflow_ref: 'acme/plugin/.github/workflows/release.yml@refs/tags/v1',
	run_id: '30',
	run_attempt: '1',
	jti: 'one',
	exp: 2000000000,
	iat: 1999999700,
};

const defaultBranchClaims = {
	...gh,
	ref: 'refs/heads/release/current',
	ref_type: 'branch',
	sha: 'b'.repeat(40),
	workflow_ref: 'acme/plugin/.github/workflows/release.yml@refs/heads/release/current',
};

test('default branch authorization preserves workflow identity and skips lookup for tags', async () => {
	let requests = 0;
	const lookup = async (request: Request): Promise<Response> => {
		requests++;
		expect(request.url).toBe(
			request.method === 'GET'
				? 'https://github.com/acme/plugin.git/info/refs?service=git-upload-pack'
				: 'https://github.com/acme/plugin.git/git-upload-pack',
		);
		expect(request.redirect).toBe('manual');
		expect(request.headers.has('authorization')).toBe(false);
		expect(request.signal).toBeDefined();
		return new Response(request.method === 'GET' ? gitDiscovery : gitHead(), {
			headers: {
				'content-type': request.method === 'GET'
					? 'application/x-git-upload-pack-advertisement'
					: 'application/x-git-upload-pack-result',
			},
		});
	};
	expect((await publisher(gh, s, identity => resolvePublisherDefaultBranch(identity, lookup))).identity.default_branch)
		.toBeUndefined();
	expect(requests).toBe(0);
	const authorized = await publisher(
		defaultBranchClaims,
		s,
		identity => resolvePublisherDefaultBranch(identity, lookup),
	);
	expect(authorized.identity.default_branch).toBe('release/current');
	expect(authorized.identity.commit).toBe('b'.repeat(40));
	expect(requests).toBe(2);
	for (const patch of [
		{ repository: 'other/plugin' },
		{ repository_id: '0' },
		{ repository_owner_id: undefined },
		{ repository_visibility: 'private' },
		{ ref: 'refs/heads/feature', workflow_ref: 'acme/plugin/.github/workflows/release.yml@refs/heads/feature' },
		{ workflow_ref: 'other/plugin/.github/workflows/release.yml@refs/heads/release/current' },
		{ workflow_ref: 'acme/plugin/.github/workflows/release.yml@refs/heads/other' },
		{ event_name: 'pull_request_target' },
	]) {
		await expect(
			publisher(
				{ ...defaultBranchClaims, ...patch },
				s,
				identity => resolvePublisherDefaultBranch(identity, lookup),
			),
		).rejects.toThrow();
	}
});

test('default branch lookup rejects unavailable or inconsistent repository evidence without upstream details', async () => {
	const responses = [
		new Response('upstream-secret', { status: 500 }),
		new Response(null, { status: 302, headers: { location: 'https://other.example/secret' } }),
		new Response('upstream-secret'),
		new Response(' '.repeat(65537)),
		new Response(new Uint8Array([255])),
	];
	for (const response of responses) {
		await expect(
			publisher(
				defaultBranchClaims,
				s,
				identity => resolvePublisherDefaultBranch(identity, async () => response),
			),
		).rejects.toThrow(
			'The publisher repository default branch could not be verified.',
		);
	}
	await expect(
		publisher(defaultBranchClaims, s, identity => resolvePublisherDefaultBranch(identity, async () => {
			throw new Error('upstream-secret');
		})),
	).rejects.toThrow('The publisher repository default branch could not be verified.');
});

test('Git HEAD must advertise a branch symref', async () => {
	for (const head of [
		gitHead(''),
		gitHead('refs/tags/v1'),
		'0000',
		`${packet('unborn HEAD symref-target:refs/heads/main\n')}0000`,
	]) {
		await expect(
			publisher(
				defaultBranchClaims,
				s,
				identity =>
					resolvePublisherDefaultBranch(
						identity,
						async request =>
							new Response(request.method === 'GET' ? gitDiscovery : head, {
								headers: {
									'content-type': request.method === 'GET'
										? 'application/x-git-upload-pack-advertisement'
										: 'application/x-git-upload-pack-result',
								},
							}),
					),
			),
		).rejects.toThrow('The publisher repository default branch could not be verified.');
	}
});

test('Git ls-refs rejects redirects, malformed packets and unexpected content types', async () => {
	for (const response of [
		new Response(null, { status: 302, headers: { location: 'https://other.example/repository' } }),
		new Response('malformed upstream packets', { headers: { 'content-type': 'application/x-git-upload-pack-result' } }),
		new Response(gitHead(), { headers: { 'content-type': 'text/html' } }),
	]) {
		let requests = 0;
		await expect(
			publisher(defaultBranchClaims, s, identity => resolvePublisherDefaultBranch(identity, async request => {
				requests++;
				return request.method === 'GET'
					? new Response(gitDiscovery, { headers: { 'content-type': 'application/x-git-upload-pack-advertisement' } })
					: response;
			})),
		).rejects.toThrow('The publisher repository default branch could not be verified.');
		expect(requests).toBe(2);
	}
});

test('Git protocol v0 resolves the HEAD branch without listing objects', async () => {
	let requests = 0;
	const advertisement = packet('# service=git-upload-pack\n') + '0000'
		+ packet(`${'a'.repeat(40)} HEAD\0symref=HEAD:refs/heads/release/current\n`) + '0000';
	const authorized = await publisher(
		defaultBranchClaims,
		s,
		identity => resolvePublisherDefaultBranch(identity, async request => {
			requests++;
			expect(request.method).toBe('GET');
			return new Response(advertisement, {
				headers: { 'content-type': 'application/x-git-upload-pack-advertisement' },
			});
		}),
	);
	expect(authorized.identity.default_branch).toBe('release/current');
	expect(requests).toBe(1);
});

test('Git response limits apply to the ls-refs response and cancel oversized streams', async () => {
	let cancelled = false;
	await expect(
		publisher(defaultBranchClaims, s, identity => resolvePublisherDefaultBranch(identity, async request => {
			if (request.method === 'GET') {
				return new Response(gitDiscovery, {
					headers: { 'content-type': 'application/x-git-upload-pack-advertisement' },
				});
			}
			return new Response(
				new ReadableStream<Uint8Array>({
					pull(controller) {
						controller.enqueue(new Uint8Array(65537));
					},
					cancel() {
						cancelled = true;
					},
				}),
				{ headers: { 'content-type': 'application/x-git-upload-pack-result' } },
			);
		})),
	).rejects.toThrow('The publisher repository default branch could not be verified.');
	expect(cancelled).toBe(true);
});

test('Git discovery and ls-refs share a bounded abort signal', async () => {
	let discoverySignal: AbortSignal | undefined;
	await expect(
		publisher(defaultBranchClaims, s, identity => resolvePublisherDefaultBranch(identity, async request => {
			if (request.method === 'GET') {
				discoverySignal = request.signal;
				return new Response(gitDiscovery, {
					headers: { 'content-type': 'application/x-git-upload-pack-advertisement' },
				});
			}
			return await new Promise<Response>((_resolve, reject) => {
				request.signal.addEventListener('abort', () => reject(new Error('private upstream timeout')), { once: true });
			});
		})),
	).rejects.toThrow('The publisher repository default branch could not be verified.');
	expect(discoverySignal?.aborted).toBe(true);
}, 10000);

describe('publisher claims', () => {
	test('accepts own public tag and rejects foreign repositories, PR events and mismatched ref types', async () => {
		expect((await publisher(gh, s)).identity.repository_id).toBe('10');
		for (
			const sub of [
				'repo:acme@20/plugin@10:ref:refs/tags/v1',
				'custom:publisher:subject',
			]
		) {
			expect((await publisher({ ...gh, sub }, s)).identity.subject).toBe(sub);
		}
		for (
			const patch of [
				{ repository: 'attacker/plugin' },
				{ event_name: 'pull_request' },
				{ event_name: 'pull_request_target' },
				{ repository_visibility: 'private' },
				{ ref_type: 'branch' },
				{ workflow_ref: 'acme/other/.github/workflows/release.yml@refs/tags/v1' },
			]
		) {
			await expect(publisher({ ...gh, ...patch }, s)).rejects.toThrow();
		}
	});
	test('GitLab uses job project identity and denies MR or foreign configuration', async () => {
		const gl: JWTPayload = {
			iss: gitlabIssuer,
			sub: 'project_id:10:ref_type:tag:ref:v1',
			job_project_id: '10',
			job_namespace_id: '20',
			job_project_path: 'acme/group/plugin',
			project_id: '10',
			project_path: 'acme/group/plugin',
			project_visibility: 'public',
			ref: 'v1',
			ref_path: 'refs/tags/v1',
			ref_type: 'tag',
			pipeline_source: 'push',
			sha: 'a'.repeat(40),
			ci_config_sha: 'a'.repeat(40),
			ci_config_ref_uri: 'gitlab.com/acme/group/plugin//.gitlab-ci.yml@refs/tags/v1',
			pipeline_id: '30',
			job_id: '40',
			exp: 2000000000,
			iat: 1999999700,
			jti: 'one',
		};
		const input = submission({
			...s,
			provider: 'gitlab',
			repository: 'acme/group/plugin',
		});
		expect((await publisher(gl, input)).identity.repository_id).toBe('10');
		expect(
			(await publisher({ ...gl, sub: 'custom:gitlab:subject' }, input)).identity
				.subject,
		).toBe('custom:gitlab:subject');
		for (
			const patch of [
				{ pipeline_source: 'merge_request_event' },
				{ job_project_id: '99' },
				{ ci_config_ref_uri: null },
				{ ci_config_sha: 'b'.repeat(40) },
			]
		) {
			await expect(publisher({ ...gl, ...patch }, input)).rejects.toThrow();
		}
	});
	test('consumer exact repository ID, workflow, branch and safe event', () => {
		const policy = {
			REGISTRY_ORIGIN: origin,
			REGISTRY_REPOSITORY_ID: '10',
			REGISTRY_WORKFLOW_REF: 'acme/plugin/.github/workflows/admission.yml@refs/heads/master',
		};
		const claims = {
			...gh,
			sub: 'repo:acme/plugin:ref:refs/heads/master',
			ref: 'refs/heads/master',
			ref_type: 'branch',
			event_name: 'schedule',
			workflow_ref: policy.REGISTRY_WORKFLOW_REF,
		};
		expect(consumer(claims, policy).run_id).toBe('30:1');
		expect(
			consumer(
				{ ...claims, sub: 'repo:acme@20/plugin@10:ref:refs/heads/master' },
				policy,
			).run_id,
		).toBe('30:1');
		expect(
			consumer({ ...claims, sub: 'custom:consumer:subject' }, policy).run_id,
		).toBe('30:1');
		for (
			const patch of [
				{ repository_id: '11' },
				{ event_name: 'push' },
				{ ref: 'refs/heads/main' },
				{ workflow_ref: 'attacker/workflow' },
			]
		) {
			expect(() => consumer({ ...claims, ...patch }, policy)).toThrow();
		}
	});
});

test('JWT verifies signature, issuer, audience, expiry and max token age', async () => {
	const pair = await generateKeyPair('RS256');
	const wrong = await generateKeyPair('RS256');
	const resolve: JWTVerifyGetKey = async () => pair.publicKey;
	const keys = new Map([[githubIssuer, resolve]]);
	const now = Math.floor(Date.now() / 1000);
	async function token(
		patch: JWTPayload = {},
		badKey = false,
	): Promise<string> {
		return new SignJWT({
			...gh,
			aud: origin,
			iat: now,
			nbf: now - 1,
			exp: now + 300,
			...patch,
		})
			.setProtectedHeader({ alg: 'RS256' })
			.sign(badKey ? wrong.privateKey : pair.privateKey);
	}
	expect((await verify(await token(), origin, keys)).iss).toBe(githubIssuer);
	for (
		const signed of [
			await token({}, true),
			await token({ iss: 'https://evil.example' }),
			await token({ aud: `${origin}/validator` }),
			await token({ exp: now - 60 }),
			await token({ iat: now - 700 }),
			await token({ nbf: now + 60 }),
		]
	) {
		await expect(verify(signed, origin, keys)).rejects.toThrow(
			'The OIDC token is invalid or has expired.',
		);
	}
});

test('strict submission rejects extra fields and host-like repositories', () => {
	expect(() => submission({ ...s, url: 'https://evil.example' })).toThrow();
	expect(() => submission({ ...s, repository: 'https://github.com/acme/plugin' })).toThrow();
	expect(() => submission({ ...s, provider: 'gitea' })).toThrow();
});

test('validator diagnostics identify each failed check without echoing claims', async () => {
	const policy = {
		REGISTRY_ORIGIN: origin,
		REGISTRY_REPOSITORY_ID: '10',
		REGISTRY_WORKFLOW_REF: 'acme/plugin/.github/workflows/admission.yml@refs/heads/master',
	};
	const claims = {
		...gh,
		ref: 'refs/heads/master',
		ref_type: 'branch',
		event_name: 'schedule',
		workflow_ref: policy.REGISTRY_WORKFLOW_REF,
	};
	const cases: { patch: JWTPayload; code: AuthErrorCode }[] = [
		{ patch: { iss: 'private-claim-value' }, code: 'github_issuer' },
		{ patch: { repository_visibility: 'private-claim-value' }, code: 'github_visibility' },
		{ patch: { sub: '' }, code: 'github_subject' },
		{ patch: { repository: '' }, code: 'github_repository' },
		{ patch: { ref: '' }, code: 'github_ref' },
		{ patch: { sha: 'private-claim-value' }, code: 'github_commit' },
		{ patch: { workflow_ref: '' }, code: 'github_workflow' },
		{ patch: { repository_id: '11' }, code: 'validator_repository' },
		{ patch: { workflow_ref: 'private-claim-value' }, code: 'validator_workflow' },
		{ patch: { ref: 'private-claim-value' }, code: 'validator_ref' },
		{ patch: { ref_type: 'private-claim-value' }, code: 'validator_ref_type' },
		{ patch: { event_name: 'private-claim-value' }, code: 'validator_event' },
		{ patch: { event_name: undefined }, code: 'validator_event' },
	];
	const numericClaims: { field: string; code: AuthErrorCode }[] = [
		{ field: 'repository_id', code: 'github_repository_id' },
		{ field: 'repository_owner_id', code: 'github_owner_id' },
		{ field: 'run_id', code: 'github_run_id' },
		{ field: 'run_attempt', code: 'github_run_attempt' },
	];
	for (const { field, code } of numericClaims) {
		for (const value of [undefined, 10, '', '0', 'private-claim-value']) {
			cases.push({ patch: { [field]: value }, code });
		}
	}
	for (const item of cases) {
		try {
			consumer({ ...claims, ...item.patch }, policy);
			throw new Error('unauthorized validator was accepted');
		} catch (error) {
			if (!(error instanceof HttpError)) throw error;
			expect(error.status).toBe(403);
			expect(error.code).toBe(item.code);
			const response = errorResponse(error);
			expect(response.status).toBe(403);
			const body = await response.text();
			expect(body).toContain(`"code":"${item.code}"`);
			expect(body).not.toContain('private-claim-value');
		}
	}
	expect(consumer(claims, policy).repository_id).toBe('10');
});
