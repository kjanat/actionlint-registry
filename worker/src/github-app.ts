import { importPKCS8, SignJWT } from 'jose';
import { actionMajorVersionFilePath } from '#action-major-version';
import { registryRepository } from '#registry-repository';

export interface GitHubAppConfig {
	GITHUB_APP_CLIENT_ID: string;
	GITHUB_APP_INSTALLATION_ID: string;
	GITHUB_APP_PRIVATE_KEY: string;
	REGISTRY_REPOSITORY_ID: string;
}

export interface DispatchResult {
	runID: string | null;
}

export type GitHubFetch = (request: Request) => Promise<Response>;

type InstallationGrantFailureReason =
	| 'permissions'
	| 'repositories-count'
	| 'repository-identity'
	| 'token-format'
	| 'expiry';
type InstallationTokenStage = 'configuration' | 'signing' | 'installation-token' | 'installation-grant';

type GitHubAppFailureDetails<RequestStage extends string, ResponseStage extends string> =
	| { code: 'invalid'; stage: InstallationTokenStage | RequestStage | ResponseStage }
	| { code: 'invalid'; stage: 'installation-grant'; reason: InstallationGrantFailureReason }
	| { code: 'request-failed'; stage: 'installation-token' | RequestStage }
	| { code: 'http-error'; stage: 'installation-token' | RequestStage; status: number };

type DispatchFailureDetails = GitHubAppFailureDetails<'workflow-dispatch', 'dispatch-response'>;
export type DeploymentProtectionRuleReviewFailureDetails = GitHubAppFailureDetails<
	'deployment-protection-rule-review',
	never
>;

export type ActionMajorVersionFileAtCommitLookupFailureDetails = GitHubAppFailureDetails<
	'action-major-version-file-lookup',
	'action-major-version-file-response'
>;

type GitHubAppFailureConstructor<Details> = new(details: Details) => Error;

/** Only locally constructed classifications survive; never retain upstream errors or their causes. */
export class DispatchFailure extends Error {
	constructor(readonly details: DispatchFailureDetails) {
		super('The GitHub App could not dispatch registry validation.');
		this.name = 'DispatchFailure';
	}
}

export class DeploymentProtectionRuleReviewFailure extends Error {
	constructor(readonly details: DeploymentProtectionRuleReviewFailureDetails) {
		super('The GitHub App could not review the deployment.');
		this.name = 'DeploymentProtectionRuleReviewFailure';
	}
}

export class ActionMajorVersionFileAtCommitLookupFailure extends Error {
	constructor(readonly details: ActionMajorVersionFileAtCommitLookupFailureDetails) {
		super('The GitHub App could not read the action major version file at the commit.');
		this.name = 'ActionMajorVersionFileAtCommitLookupFailure';
	}
}

export type InstallationTokenPermissionSet =
	| { readonly actions: 'write' }
	| { readonly deployments: 'write' }
	| { readonly contents: 'read' };

export type ActionMajorVersionFileAtCommit =
	| { kind: 'present'; fileContents: string }
	| { kind: 'absent' };

export interface DeploymentProtectionRuleReview {
	workflowRunID: string;
	environmentName: string;
	state: 'approved' | 'rejected';
	comment: string;
}

const api = 'https://api.github.com';
const maxResponse = 65536;

function derLength(length: number): number[] {
	if (length < 128) return [length];
	const bytes: number[] = [];
	for (let remaining = length; remaining > 0; remaining = Math.floor(remaining / 256)) {
		bytes.unshift(remaining % 256);
	}
	return [128 + bytes.length, ...bytes];
}

/** GitHub downloads PKCS#1 keys, which Web Crypto requires inside a PKCS#8 envelope. */
function pkcs8(pem: string): string {
	if (pem.length > 16384) throw new Error('The private key is too large.');
	const match = /^-----BEGIN (RSA PRIVATE KEY|PRIVATE KEY)-----\s+([A-Za-z0-9+/=\s]+)-----END \1-----$/u.exec(
		pem.trim(),
	);
	if (!match || match[1] === undefined || match[2] === undefined) {
		throw new Error('The private key format is invalid.');
	}
	const encoded = match[2].replace(/\s/gu, '');
	const decoded = atob(encoded);
	if (btoa(decoded) !== encoded) throw new Error('The private key encoding is invalid.');
	if (match[1] === 'PRIVATE KEY') return pem.trim();
	// PrivateKeyInfo contains version zero, rsaEncryption with NULL parameters, and the key octets.
	const key = Array.from(decoded, character => character.charCodeAt(0));
	const contents = /* dprint-ignore */ [
    2, 1, 0, 48, 13, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0, 4,
		...derLength(key.length),
		...key,
	];
	const wrapped = [48, ...derLength(contents.length), ...contents];
	const base64 = btoa(String.fromCharCode(...wrapped));
	return `-----BEGIN PRIVATE KEY-----\n${base64}\n-----END PRIVATE KEY-----`;
}

function record(value: unknown): Record<string, unknown> {
	if (value === null || typeof value !== 'object' || Array.isArray(value)) {
		throw new Error('GitHub returned an invalid response.');
	}
	return Object.fromEntries(Object.entries(value));
}

async function responseJSON(response: Response): Promise<Record<string, unknown>> {
	if (response.body === null) throw new Error('GitHub returned an empty response.');
	const reader = response.body.getReader();
	const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
	let length = 0;
	let text = '';
	try {
		for (;;) {
			const chunk = await reader.read();
			if (chunk.done) break;
			length += chunk.value.byteLength;
			if (length > maxResponse) {
				await reader.cancel();
				throw new Error('GitHub returned an oversized response.');
			}
			text += decoder.decode(chunk.value, { stream: true });
		}
		return record(JSON.parse(text + decoder.decode()));
	} finally {
		reader.releaseLock();
	}
}

async function post<RequestStage extends string>(
	failure: GitHubAppFailureConstructor<
		| { code: 'invalid'; stage: RequestStage }
		| { code: 'request-failed'; stage: RequestStage }
		| { code: 'http-error'; stage: RequestStage; status: number }
	>,
	fetcher: GitHubFetch,
	stage: RequestStage,
	path: string,
	token: string,
	body: unknown,
	signal = AbortSignal.timeout(10000),
): Promise<Response> {
	let response: Response;
	try {
		response = await fetcher(
			new Request(api + path, {
				method: 'POST',
				// Workerd supports manual/follow only. Reject non-2xx below.
				// Never forward the installation token across a redirect.
				redirect: 'manual',
				signal,
				headers: {
					authorization: `Bearer ${token}`,
					accept: 'application/vnd.github+json',
					'content-type': 'application/json',
					'user-agent': 'actionlint-registry',
					'x-github-api-version': '2026-03-10',
				},
				body: JSON.stringify(body),
			}),
		);
	} catch {
		throw new failure({ code: 'request-failed', stage });
	}
	if (!response.ok) {
		try {
			await response.body?.cancel();
		} catch {
			// Cancellation errors cannot replace the known HTTP failure or expose response details.
		}
		if (!Number.isInteger(response.status) || response.status < 100 || response.status > 599) {
			throw new failure({ code: 'invalid', stage });
		}
		throw new failure({ code: 'http-error', stage, status: response.status });
	}
	return response;
}

export function isGitHubAppConfigurationWellFormed(config: GitHubAppConfig): boolean {
	return typeof config.GITHUB_APP_CLIENT_ID === 'string'
		&& /^[A-Za-z0-9_.-]{1,128}$/u.test(config.GITHUB_APP_CLIENT_ID)
		&& typeof config.GITHUB_APP_INSTALLATION_ID === 'string'
		&& /^[1-9][0-9]{0,19}$/u.test(config.GITHUB_APP_INSTALLATION_ID)
		&& config.REGISTRY_REPOSITORY_ID === registryRepository.id;
}

async function mintRegistryRepositoryInstallationToken(
	failure: GitHubAppFailureConstructor<GitHubAppFailureDetails<never, never>>,
	config: GitHubAppConfig,
	fetcher: GitHubFetch,
	requestedPermissionSet: InstallationTokenPermissionSet,
	signal?: AbortSignal,
): Promise<string> {
	let stage: InstallationTokenStage = 'configuration';
	try {
		if (!isGitHubAppConfigurationWellFormed(config)) throw new Error('The GitHub App configuration is invalid.');
		stage = 'signing';
		const now = Math.floor(Date.now() / 1000);
		const key = await importPKCS8(pkcs8(config.GITHUB_APP_PRIVATE_KEY), 'RS256');
		const jwt = await new SignJWT({})
			.setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
			.setIssuer(config.GITHUB_APP_CLIENT_ID)
			.setIssuedAt(now - 60)
			.setExpirationTime(now + 300)
			.sign(key);
		const response = await post(
			failure,
			fetcher,
			'installation-token',
			`/app/installations/${config.GITHUB_APP_INSTALLATION_ID}/access_tokens`,
			jwt,
			{
				repository_ids: [Number(registryRepository.id)],
				permissions: requestedPermissionSet,
			},
			signal,
		);
		stage = 'installation-token';
		const grant = await responseJSON(response);
		stage = 'installation-grant';
		const grantedPermissions = record(grant.permissions);
		const requestedPermissions = Object.entries(requestedPermissionSet);
		if (
			requestedPermissions.some(([name, access]) => grantedPermissions[name] !== access)
			|| Object.entries(grantedPermissions).some(([name, access]) =>
				!requestedPermissions.some(([requestedName]) => requestedName === name)
				&& (name !== 'metadata' || access !== 'read')
			)
		) throw new failure({ code: 'invalid', stage, reason: 'permissions' });
		if (!Array.isArray(grant.repositories) || grant.repositories.length !== 1) {
			throw new failure({ code: 'invalid', stage, reason: 'repositories-count' });
		}
		const grantedRepository = record(grant.repositories[0]);
		if (
			grantedRepository.id !== Number(registryRepository.id)
			|| grantedRepository.full_name !== registryRepository.fullName
		) {
			throw new failure({ code: 'invalid', stage, reason: 'repository-identity' });
		}
		// Opaque bearer credentials: GitHub's stateless tokens exceed the old
		// length and contain JWT punctuation. Validate transport safety only.
		if (
			typeof grant.token !== 'string' || grant.token.length > 8192
			|| !/^[A-Za-z0-9._~+/-]+=*$/u.test(grant.token)
		) {
			throw new failure({ code: 'invalid', stage, reason: 'token-format' });
		}
		if (
			typeof grant.expires_at !== 'string' || !Number.isFinite(Date.parse(grant.expires_at))
			|| Date.parse(grant.expires_at) <= Date.now() + 30000
		) throw new failure({ code: 'invalid', stage, reason: 'expiry' });
		return grant.token;
	} catch (error) {
		// Upstream errors may contain credentials or signed request details.
		if (error instanceof failure) throw error;
		throw new failure({ code: 'invalid', stage });
	}
}

/** Dispatch only wakes the trusted consumer; the durable OIDC receipt remains its authority. */
export async function dispatchAdmission(
	config: GitHubAppConfig,
	fetcher: GitHubFetch = request => fetch(request),
): Promise<DispatchResult> {
	const token = await mintRegistryRepositoryInstallationToken(DispatchFailure, config, fetcher, { actions: 'write' });
	const dispatched = await post(
		DispatchFailure,
		fetcher,
		'workflow-dispatch',
		`/repos/${registryRepository.fullName}/actions/workflows/admission.yml/dispatches`,
		token,
		{ ref: 'master' },
	);
	try {
		// Earlier GitHub API versions returned 204 without a workflow run identity.
		if (dispatched.status === 204) return { runID: null };
		if (dispatched.status !== 200) {
			await dispatched.body?.cancel();
			throw new Error('GitHub returned an unexpected dispatch status.');
		}
		const result = await responseJSON(dispatched);
		if (
			typeof result.workflow_run_id !== 'number' || !Number.isSafeInteger(result.workflow_run_id)
			|| result.workflow_run_id <= 0
		) {
			throw new Error('GitHub returned an invalid workflow run identity.');
		}
		return { runID: String(result.workflow_run_id) };
	} catch {
		throw new DispatchFailure({ code: 'invalid', stage: 'dispatch-response' });
	}
}

export async function submitDeploymentProtectionRuleReview(
	config: GitHubAppConfig,
	review: DeploymentProtectionRuleReview,
	fetcher: GitHubFetch = request => fetch(request),
	signal?: AbortSignal,
): Promise<void> {
	if (!/^[1-9][0-9]{0,19}$/u.test(review.workflowRunID)) {
		throw new DeploymentProtectionRuleReviewFailure({ code: 'invalid', stage: 'deployment-protection-rule-review' });
	}
	const token = await mintRegistryRepositoryInstallationToken(
		DeploymentProtectionRuleReviewFailure,
		config,
		fetcher,
		{ deployments: 'write' },
		signal,
	);
	const reviewed = await post(
		DeploymentProtectionRuleReviewFailure,
		fetcher,
		'deployment-protection-rule-review',
		`/repos/${registryRepository.fullName}/actions/runs/${review.workflowRunID}/deployment_protection_rule`,
		token,
		{ environment_name: review.environmentName, state: review.state, comment: review.comment },
		signal,
	);
	if (reviewed.status === 204) return;
	await reviewed.body?.cancel().catch(() => undefined);
	throw new DeploymentProtectionRuleReviewFailure({ code: 'invalid', stage: 'deployment-protection-rule-review' });
}

const maximumActionMajorVersionFileBytes = 64;
const commitSHAPattern = /^[0-9a-f]{40}$/u;

async function actionMajorVersionFileContentsWithinLimit(response: Response): Promise<string> {
	if (response.body === null) throw new Error('GitHub returned an empty response.');
	const reader = response.body.getReader();
	const chunks: Uint8Array[] = [];
	let length = 0;
	try {
		for (;;) {
			const chunk = await reader.read();
			if (chunk.done) break;
			length += chunk.value.byteLength;
			if (length > maximumActionMajorVersionFileBytes) {
				await reader.cancel();
				throw new Error('GitHub returned an oversized action major version file.');
			}
			chunks.push(chunk.value);
		}
	} finally {
		reader.releaseLock();
	}
	const fileBytes = new Uint8Array(length);
	let offset = 0;
	for (const chunk of chunks) {
		fileBytes.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(fileBytes);
}

export async function readActionMajorVersionFileAtCommit(
	config: GitHubAppConfig,
	commitSHA: string,
	fetcher: GitHubFetch = request => fetch(request),
	signal: AbortSignal = AbortSignal.timeout(10000),
): Promise<ActionMajorVersionFileAtCommit> {
	if (!commitSHAPattern.test(commitSHA)) {
		throw new ActionMajorVersionFileAtCommitLookupFailure({
			code: 'invalid',
			stage: 'action-major-version-file-lookup',
		});
	}
	const token = await mintRegistryRepositoryInstallationToken(
		ActionMajorVersionFileAtCommitLookupFailure,
		config,
		fetcher,
		{ contents: 'read' },
		signal,
	);
	let response: Response;
	try {
		response = await fetcher(
			new Request(
				`${api}/repos/${registryRepository.fullName}/contents/${actionMajorVersionFilePath}?ref=${commitSHA}`,
				{
					method: 'GET',
					redirect: 'manual',
					signal,
					headers: {
						authorization: `Bearer ${token}`,
						accept: 'application/vnd.github.raw+json',
						'user-agent': 'actionlint-registry',
						'x-github-api-version': '2026-03-10',
					},
				},
			),
		);
	} catch {
		throw new ActionMajorVersionFileAtCommitLookupFailure({
			code: 'request-failed',
			stage: 'action-major-version-file-lookup',
		});
	}
	if (response.status !== 200) {
		await response.body?.cancel().catch(() => undefined);
		if (response.status === 404) return { kind: 'absent' };
		if (!Number.isInteger(response.status) || response.status < 100 || response.status > 599) {
			throw new ActionMajorVersionFileAtCommitLookupFailure({
				code: 'invalid',
				stage: 'action-major-version-file-lookup',
			});
		}
		throw new ActionMajorVersionFileAtCommitLookupFailure({
			code: 'http-error',
			stage: 'action-major-version-file-lookup',
			status: response.status,
		});
	}
	try {
		return { kind: 'present', fileContents: await actionMajorVersionFileContentsWithinLimit(response) };
	} catch {
		throw new ActionMajorVersionFileAtCommitLookupFailure({
			code: 'invalid',
			stage: 'action-major-version-file-response',
		});
	}
}
