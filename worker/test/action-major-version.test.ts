import { describe, expect, test } from 'bun:test';
import { readFile } from 'node:fs/promises';
import { parseActionMajorVersionFileContents } from '#action-major-version';
import {
	embeddedActionMajorVersionOfDeployedWorker,
	parseEmbeddedActionMajorVersionOrFailTheWorkerStartup,
} from '#embedded-action-major-version-of-deployed-worker';

describe('Action major version file parsing', () => {
	const validFileContents: Array<[string, number]> = [
		['1', 1],
		['1\n', 1],
		['2\n', 2],
		['10\n', 10],
		[String(Number.MAX_SAFE_INTEGER), Number.MAX_SAFE_INTEGER],
	];
	for (const [fileContents, actionMajorVersion] of validFileContents) {
		test(`It parses ${JSON.stringify(fileContents)} as ${actionMajorVersion}.`, () => {
			expect(parseActionMajorVersionFileContents(fileContents)).toBe(actionMajorVersion);
		});
	}

	const invalidFileContents = [
		'',
		'\n',
		'0',
		'0\n',
		'01',
		'-1',
		'+1',
		'1.0',
		'v1',
		' 1',
		'1 ',
		'1\n\n',
		'1\r\n',
		'\n1',
		'１',
		'9007199254740993',
	];
	for (const fileContents of invalidFileContents) {
		test(`It refuses ${JSON.stringify(fileContents)}.`, () => {
			expect(parseActionMajorVersionFileContents(fileContents)).toBeUndefined();
		});
	}
});

describe('Embedded action major version of the deployed worker', () => {
	test('It embeds the repository action major version file.', async () => {
		const repositoryFileContents = await readFile(`${import.meta.dir}/../../.github/action-major-version`, 'utf8');
		expect(embeddedActionMajorVersionOfDeployedWorker).toBe(
			parseActionMajorVersionFileContents(repositoryFileContents) ?? Number.NaN,
		);
	});

	test('It fails the worker startup for an invalid embedded file.', () => {
		for (const embeddedFileContents of ['', '0\n', 'v1\n']) {
			expect(() => parseEmbeddedActionMajorVersionOrFailTheWorkerStartup(embeddedFileContents)).toThrow(
				'The worker build embedded an invalid .github/action-major-version.',
			);
		}
		expect(parseEmbeddedActionMajorVersionOrFailTheWorkerStartup('3\n')).toBe(3);
	});
});
