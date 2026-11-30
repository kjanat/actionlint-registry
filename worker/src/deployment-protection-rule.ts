import { HttpError, text } from '#model';

export interface DeploymentProtectionRuleRequest {
	environmentName: string;
	triggeringEvent: string;
	gitRef: string;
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

const registryRepositoryFullName = 'kjanat/actionlint-registry';
const deploymentProtectionRuleCallbackURLPattern =
	/^https:\/\/api\.github\.com\/repos\/kjanat\/actionlint-registry\/actions\/runs\/([1-9][0-9]{0,19})\/deployment_protection_rule$/u;

const deploymentEnvironmentPolicies: ReadonlyMap<string, DeploymentEnvironmentPolicy> = new Map([
	['registry', {
		requiredGitRef: 'refs/heads/master',
		trustedTriggeringEvents: new Set(['push', 'schedule', 'workflow_dispatch']),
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

function payloadText(value: unknown): string {
	try {
		return text(value, 512);
	} catch {
		throw invalidDeploymentProtectionRulePayload();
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
		|| repository.full_name !== registryRepositoryFullName
		|| typeof payload.deployment_callback_url !== 'string'
	) throw invalidDeploymentProtectionRulePayload();
	const workflowRunID = deploymentProtectionRuleCallbackURLPattern.exec(payload.deployment_callback_url)?.[1];
	if (workflowRunID === undefined) throw invalidDeploymentProtectionRulePayload();
	return {
		environmentName: payloadText(payload.environment),
		triggeringEvent: payloadText(payload.event),
		gitRef: payloadText(payload.ref),
		workflowRunID,
	};
}

export function decideDeploymentProtectionRuleVerdict(
	request: Pick<DeploymentProtectionRuleRequest, 'environmentName' | 'triggeringEvent' | 'gitRef'>,
): DeploymentProtectionRuleVerdict {
	const policy = deploymentEnvironmentPolicies.get(request.environmentName);
	if (policy === undefined) {
		return { state: 'rejected', comment: 'The registry bot has no deployment policy for this environment.' };
	}
	if (request.gitRef !== policy.requiredGitRef) {
		return {
			state: 'rejected',
			comment: `The ${request.environmentName} environment accepts runs on ${policy.requiredGitRef} only.`,
		};
	}
	if (!policy.trustedTriggeringEvents.has(request.triggeringEvent)) {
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
