import { HttpError, text } from '#model';
import { registryRepository } from '#registry-repository';

export interface DeploymentProtectionRuleRequest {
	environmentName: string | undefined;
	triggeringEvent: string | undefined;
	gitRef: string | undefined;
	commitSHA: string | undefined;
	workflowRunID: string;
}

export interface DeploymentProtectionRuleExpectedIdentity {
	GITHUB_APP_INSTALLATION_ID: string;
	REGISTRY_REPOSITORY_ID: string;
}

export interface DeploymentProtectionRuleVerdict {
	state: 'approved' | 'rejected';
	comment: string;
}

interface DeploymentEnvironmentPolicy {
	requiredGitRef: string;
	trustedTriggeringEvents: ReadonlySet<string>;
}

export const registryDeploymentEnvironment = 'registry';
export const actionBumpDeploymentEnvironment = 'action-bump';
const deploymentProtectionRuleCallbackURLPattern = new RegExp(
	String.raw`^https://api\.github\.com/repos/${
		registryRepository.fullName.replaceAll('.', '\\.')
	}/actions/runs/([1-9][0-9]{0,19})/deployment_protection_rule$`,
	'u',
);

const deploymentEnvironmentPolicies: ReadonlyMap<string, DeploymentEnvironmentPolicy> = new Map([
	[registryDeploymentEnvironment, {
		// GitHub sends the short name after the registry environment filters deployments to the master branch and excludes tags.
		requiredGitRef: 'master',
		trustedTriggeringEvents: new Set(['push', 'schedule', 'workflow_dispatch']),
	}],
	[actionBumpDeploymentEnvironment, {
		requiredGitRef: 'master',
		trustedTriggeringEvents: new Set(['push', 'workflow_dispatch']),
	}],
]);

function invalidDeploymentProtectionRulePayload(): HttpError {
	return new HttpError(400, 'The deployment protection rule payload does not match the registry.');
}

function payloadObject(value: unknown): Record<string, unknown> {
	if (value === null || typeof value !== 'object' || Array.isArray(value)) {
		throw invalidDeploymentProtectionRulePayload();
	}
	return Object.fromEntries(Object.entries(value));
}

function deploymentCommitSHA(value: unknown): string | undefined {
	return typeof value === 'string' && /^[0-9a-f]{40}$/u.test(value) ? value : undefined;
}

function deploymentPolicyField(value: unknown): string | undefined {
	try {
		return text(value, 512);
	} catch {
		return undefined;
	}
}

export function parseDeploymentProtectionRuleRequest(
	payload: Record<string, unknown>,
	expected: DeploymentProtectionRuleExpectedIdentity,
): DeploymentProtectionRuleRequest {
	const installation = payloadObject(payload.installation);
	const repository = payloadObject(payload.repository);
	if (
		payload.action !== 'requested'
		|| typeof installation.id !== 'number' || !Number.isSafeInteger(installation.id)
		|| String(installation.id) !== expected.GITHUB_APP_INSTALLATION_ID
		|| typeof repository.id !== 'number' || !Number.isSafeInteger(repository.id)
		|| String(repository.id) !== expected.REGISTRY_REPOSITORY_ID
		|| repository.full_name !== registryRepository.fullName
		|| typeof payload.deployment_callback_url !== 'string'
	) throw invalidDeploymentProtectionRulePayload();
	const workflowRunID = deploymentProtectionRuleCallbackURLPattern.exec(payload.deployment_callback_url)?.[1];
	if (workflowRunID === undefined) throw invalidDeploymentProtectionRulePayload();
	return {
		environmentName: deploymentPolicyField(payload.environment),
		triggeringEvent: deploymentPolicyField(payload.event),
		gitRef: deploymentPolicyField(payload.ref),
		commitSHA: deploymentCommitSHA(payload.sha),
		workflowRunID,
	};
}

export function describeDeploymentRef(ref: string | undefined): string {
	if (ref === undefined) return '(missing or invalid)';
	const preview = ref.slice(0, 128).replace(
		/[^a-zA-Z0-9._/-]/gu,
		character => `\\u{${character.codePointAt(0)?.toString(16)}}`,
	);
	return ref.length > 128 ? `${preview}…` : preview;
}

export function decideDeploymentProtectionRuleVerdict(
	request: Pick<DeploymentProtectionRuleRequest, 'environmentName' | 'triggeringEvent' | 'gitRef'>,
): DeploymentProtectionRuleVerdict {
	for (const [field, value] of [
		['environment', request.environmentName],
		['event', request.triggeringEvent],
		['ref', request.gitRef],
	]) {
		if (value === undefined) {
			return { state: 'rejected', comment: `The deployment request has a missing or invalid ${field}.` };
		}
	}
	const policy = deploymentEnvironmentPolicies.get(request.environmentName ?? '');
	if (policy === undefined) {
		return { state: 'rejected', comment: 'The registry bot has no deployment policy for this environment.' };
	}
	if (request.gitRef !== policy.requiredGitRef) {
		return {
			state: 'rejected',
			comment: `The ${request.environmentName} environment accepts runs on ${policy.requiredGitRef} only.`,
		};
	}
	if (!policy.trustedTriggeringEvents.has(request.triggeringEvent ?? '')) {
		return {
			state: 'rejected',
			comment: `The ${request.environmentName} environment accepts ${
				[...policy.trustedTriggeringEvents].join(', ')
			} runs only.`,
		};
	}
	return {
		state: 'approved',
		comment: `The registry bot approved a ${request.triggeringEvent} run on ${policy.requiredGitRef}.`,
	};
}
