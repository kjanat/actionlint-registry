import type { PendingActionBumpDeploymentReviewHold } from '#action-bump-deployment-review';
import {
	actionBumpDeploymentReviewHoldDurationSeconds,
	decideActionBumpDeploymentReviewForDeployedWorker,
} from '#action-bump-deployment-review';
import { actionMajorVersionFilePath, parseActionMajorVersionFileContents } from '#action-major-version';
import type { DeploymentProtectionRuleRequest, DeploymentProtectionRuleVerdict } from '#deployment-protection-rule';
import {
	actionBumpDeploymentEnvironment,
	decideDeploymentProtectionRuleVerdict,
	describeDeploymentRef,
	parseDeploymentProtectionRuleRequest,
	registryDeploymentEnvironment,
} from '#deployment-protection-rule';
import type { ActionMajorVersionFileAtCommit, GitHubAppConfig, GitHubFetch } from '#github-app';
import {
	ActionMajorVersionFileAtCommitLookupFailure,
	DeploymentProtectionRuleReviewFailure,
	isGitHubAppConfigurationWellFormed,
	readActionMajorVersionFileAtCommit,
	submitDeploymentProtectionRuleReview,
} from '#github-app';
import { errorResponse, json } from '#http';
import { HttpError } from '#model';

export interface GitHubWebhookConfig extends GitHubAppConfig {
	GITHUB_WEBHOOK_SECRET: string;
}

export const maximumGitHubWebhookBodyBytes = 1048576;

async function readGitHubWebhookBodyWithinLimit(request: Request): Promise<Uint8Array<ArrayBuffer>> {
	const chunks: Uint8Array[] = [];
	let size = 0;
	if (request.body !== null) {
		const reader = request.body.getReader();
		try {
			for (;;) {
				const chunk = await reader.read();
				if (chunk.done) break;
				size += chunk.value.byteLength;
				if (size > maximumGitHubWebhookBodyBytes) {
					await reader.cancel();
					throw new HttpError(413, 'The webhook body exceeds 1 MiB.');
				}
				chunks.push(chunk.value);
			}
		} finally {
			reader.releaseLock();
		}
	}
	const body = new Uint8Array(new ArrayBuffer(size));
	let offset = 0;
	for (const chunk of chunks) {
		body.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return body;
}

async function isGitHubWebhookSignatureValid(
	secret: string,
	body: Uint8Array<ArrayBuffer>,
	signatureHeader: string,
): Promise<boolean> {
	const hexadecimalSignature = /^sha256=([0-9a-f]{64})$/u.exec(signatureHeader)?.[1];
	if (hexadecimalSignature === undefined) return false;
	const signature = new Uint8Array(new ArrayBuffer(32));
	for (let index = 0; index < signature.length; index++) {
		signature[index] = Number.parseInt(hexadecimalSignature.slice(index * 2, index * 2 + 2), 16);
	}
	const key = await crypto.subtle.importKey(
		'raw',
		new TextEncoder().encode(secret),
		{ name: 'HMAC', hash: 'SHA-256' },
		false,
		['verify'],
	);
	return crypto.subtle.verify('HMAC', key, signature, body);
}

function parseGitHubWebhookPayload(body: Uint8Array<ArrayBuffer>): Record<string, unknown> {
	let payload: unknown;
	try {
		payload = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(body));
	} catch {
		throw new HttpError(400, 'The webhook body is not a valid JSON object.');
	}
	if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
		throw new HttpError(400, 'The webhook body is not a valid JSON object.');
	}
	return Object.fromEntries(Object.entries(payload));
}

export interface ActionBumpDeploymentReviewDependencies {
	embeddedActionMajorVersionOfDeployedWorker: number;
	holdPendingActionBumpDeploymentReview(hold: PendingActionBumpDeploymentReviewHold): Promise<void>;
}

type ActionBumpDeploymentReviewOnWebhookDelivery =
	| DeploymentProtectionRuleVerdict
	| { state: 'held'; requiredActionMajorVersionOfRun: number };

async function decideActionBumpDeploymentReviewOnWebhookDelivery(
	request: DeploymentProtectionRuleRequest,
	config: GitHubAppConfig,
	fetcher: GitHubFetch,
	signal: AbortSignal,
	dependencies: ActionBumpDeploymentReviewDependencies,
): Promise<ActionBumpDeploymentReviewOnWebhookDelivery> {
	if (request.commitSHA === undefined) {
		return { state: 'rejected', comment: 'The deployment request has a missing or invalid sha.' };
	}
	let actionMajorVersionFile: ActionMajorVersionFileAtCommit;
	try {
		actionMajorVersionFile = await readActionMajorVersionFileAtCommit(config, request.commitSHA, fetcher, signal);
	} catch (error) {
		console.error(JSON.stringify({
			event: 'action-bump-version-lookup-failed',
			run: request.workflowRunID,
			failure: error instanceof ActionMajorVersionFileAtCommitLookupFailure ? error.details : { code: 'unexpected' },
		}));
		throw error;
	}
	const requiredActionMajorVersionOfRun = actionMajorVersionFile.kind === 'present'
		? parseActionMajorVersionFileContents(actionMajorVersionFile.fileContents)
		: undefined;
	if (requiredActionMajorVersionOfRun === undefined) {
		return {
			state: 'rejected',
			comment: `The commit ${request.commitSHA} has no valid ${actionMajorVersionFilePath}.`,
		};
	}
	const nowEpochSeconds = Math.floor(Date.now() / 1000);
	const holdDeadlineEpochSeconds = nowEpochSeconds + actionBumpDeploymentReviewHoldDurationSeconds;
	const decision = decideActionBumpDeploymentReviewForDeployedWorker({
		requiredActionMajorVersionOfRun,
		embeddedActionMajorVersionOfDeployedWorker: dependencies.embeddedActionMajorVersionOfDeployedWorker,
		nowEpochSeconds,
		holdDeadlineEpochSeconds,
	});
	if (decision.kind === 'approve') return { state: 'approved', comment: decision.comment };
	if (decision.kind === 'reject') return { state: 'rejected', comment: decision.comment };
	try {
		await dependencies.holdPendingActionBumpDeploymentReview({
			workflowRunID: request.workflowRunID,
			requiredActionMajorVersionOfRun,
			holdDeadlineEpochSeconds,
		});
	} catch (error) {
		console.error(JSON.stringify({ event: 'action-bump-deployment-review-hold-failed', run: request.workflowRunID }));
		throw error;
	}
	return { state: 'held', requiredActionMajorVersionOfRun };
}

export async function handleGitHubWebhookDelivery(
	request: Request,
	config: GitHubWebhookConfig,
	enqueueReview: (request: DeploymentProtectionRuleRequest) => Promise<void>,
): Promise<Response> {
	try {
		if (
			!isGitHubAppConfigurationWellFormed(config)
			|| typeof config.GITHUB_WEBHOOK_SECRET !== 'string'
			|| config.GITHUB_WEBHOOK_SECRET === ''
		) {
			return json({ error: 'The GitHub webhook handler is not configured correctly.' }, 503);
		}
		const signatureHeader = request.headers.get('x-hub-signature-256');
		if (signatureHeader === null) {
			throw new HttpError(401, 'The webhook signature is missing or invalid.');
		}
		const body = await readGitHubWebhookBodyWithinLimit(request);
		if (!await isGitHubWebhookSignatureValid(config.GITHUB_WEBHOOK_SECRET, body, signatureHeader)) {
			throw new HttpError(401, 'The webhook signature is missing or invalid.');
		}
		const event = request.headers.get('x-github-event');
		if (event === 'ping') return json({ status: 'ok' });
		if (event !== 'deployment_protection_rule') return json({ status: 'ignored' }, 202);
		const payload = parseGitHubWebhookPayload(body);
		if (payload.action !== 'requested') return json({ status: 'ignored' }, 202);
		await enqueueReview(parseDeploymentProtectionRuleRequest(payload, config));
		return json({ status: 'queued' }, 202);
	} catch (error) {
		if (error instanceof HttpError) return errorResponse(error);
		console.error(JSON.stringify({ event: 'deployment-review-enqueue-failed' }));
		return json({ error: 'The GitHub webhook handler is temporarily unavailable.' }, 503);
	}
}

export async function processDeploymentReview(
	deploymentProtectionRuleRequest: DeploymentProtectionRuleRequest,
	config: GitHubAppConfig,
	fetcher: GitHubFetch,
	actionBumpDeploymentReviewDependencies: ActionBumpDeploymentReviewDependencies,
): Promise<Response> {
	const deliveryDeadline = AbortSignal.timeout(8000);
	try {
		const policyVerdict = decideDeploymentProtectionRuleVerdict(deploymentProtectionRuleRequest);
		const verdict = policyVerdict.state === 'approved'
				&& deploymentProtectionRuleRequest.environmentName === actionBumpDeploymentEnvironment
			? await decideActionBumpDeploymentReviewOnWebhookDelivery(
				deploymentProtectionRuleRequest,
				config,
				fetcher,
				deliveryDeadline,
				actionBumpDeploymentReviewDependencies,
			)
			: policyVerdict;
		if (verdict.state === 'held') {
			console.info(JSON.stringify({
				event: 'action-bump-deployment-review-held',
				run: deploymentProtectionRuleRequest.workflowRunID,
				requiredActionMajorVersionOfRun: verdict.requiredActionMajorVersionOfRun,
				embeddedActionMajorVersionOfDeployedWorker:
					actionBumpDeploymentReviewDependencies.embeddedActionMajorVersionOfDeployedWorker,
			}));
			return json({ status: 'held' }, 202);
		}
		const receivedRef = describeDeploymentRef(deploymentProtectionRuleRequest.gitRef);
		try {
			await submitDeploymentProtectionRuleReview(
				config,
				{
					workflowRunID: deploymentProtectionRuleRequest.workflowRunID,
					environmentName: deploymentProtectionRuleRequest.environmentName ?? registryDeploymentEnvironment,
					state: verdict.state,
					comment: verdict.state === 'rejected' ? `${verdict.comment} Received ref: ${receivedRef}.` : verdict.comment,
				},
				fetcher,
				deliveryDeadline,
			);
		} catch (error) {
			const failure = error instanceof DeploymentProtectionRuleReviewFailure ? error.details : undefined;
			console.error(JSON.stringify({
				event: 'registry-deployment-review-failed',
				run: deploymentProtectionRuleRequest.workflowRunID,
				state: verdict.state,
				ref: receivedRef,
				failure: failure ?? { code: 'unexpected' },
			}));
			if (failure?.stage === 'configuration' || failure?.stage === 'signing') {
				return json({ error: 'The GitHub webhook handler is not configured correctly.' }, 503);
			}
			return json({ error: 'GitHub did not accept the deployment review.' }, 502);
		}
		console.info(JSON.stringify({
			event: 'registry-deployment-review-succeeded',
			...(verdict.state === 'rejected' ? { ref: receivedRef } : {}),
			run: deploymentProtectionRuleRequest.workflowRunID,
			state: verdict.state,
		}));
		return json({ status: 'reviewed', state: verdict.state });
	} catch (error) {
		if (error instanceof HttpError) return errorResponse(error);
		return json({ error: 'The GitHub webhook handler is temporarily unavailable.' }, 503);
	}
}
