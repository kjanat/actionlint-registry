import actionMajorVersionFileContentsEmbeddedAtBuildTime from '../../.github/action-major-version' with {
	type: 'text',
};
import { actionMajorVersionFilePath, parseActionMajorVersionFileContents } from '#action-major-version';

export function parseEmbeddedActionMajorVersionOrFailTheWorkerStartup(embeddedFileContents: string): number {
	const embeddedActionMajorVersion = parseActionMajorVersionFileContents(embeddedFileContents);
	if (embeddedActionMajorVersion === undefined) {
		throw new Error(`The worker build embedded an invalid ${actionMajorVersionFilePath}.`);
	}
	return embeddedActionMajorVersion;
}

export const embeddedActionMajorVersionOfDeployedWorker = parseEmbeddedActionMajorVersionOrFailTheWorkerStartup(
	actionMajorVersionFileContentsEmbeddedAtBuildTime,
);
