const actionMajorVersionFileContentsPattern = /^[1-9][0-9]*$/u;

export const actionMajorVersionFilePath = '.github/action-major-version';

export function parseActionMajorVersionFileContents(fileContents: string): number | undefined {
	const fileContentsWithoutTrailingNewline = fileContents.endsWith('\n') ? fileContents.slice(0, -1) : fileContents;
	if (!actionMajorVersionFileContentsPattern.test(fileContentsWithoutTrailingNewline)) return undefined;
	const actionMajorVersion = Number(fileContentsWithoutTrailingNewline);
	return Number.isSafeInteger(actionMajorVersion) ? actionMajorVersion : undefined;
}
