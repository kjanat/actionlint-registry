import { getRef } from 'git-remote-refs';
import type { Identity } from '#model';
import { HttpError, text } from '#model';

export type PublisherRepositoryFetch = (request: Request) => Promise<Response>;

export async function resolvePublisherDefaultBranch(
	identity: Identity,
	fetchRepository: PublisherRepositoryFetch = request => fetch(request),
): Promise<string> {
	try {
		const repositoryURL = `https://github.com/${identity.repository}.git`;
		const head = await getRef(repositoryURL, 'HEAD', {
			signal: AbortSignal.timeout(5000),
			maxResponseBytes: 65536,
			fetch: async (url, options) => {
				if (
					!(options.method === 'GET' && url === `${repositoryURL}/info/refs?service=git-upload-pack`)
					&& !(options.method === 'POST' && url === `${repositoryURL}/git-upload-pack`)
				) throw new Error('Unexpected Git transport request');
				const request = new Request(url, { ...options, redirect: 'manual' });
				const response = await fetchRepository(request);
				if (response.status !== 200 || response.redirected) {
					await response.body?.cancel();
					throw new Error('Git request failed');
				}
				return response;
			},
		});
		const target = head?.symrefTarget;
		if (target === undefined || !target.startsWith('refs/heads/')) throw new Error('HEAD is not a branch symref');
		return text(target.slice('refs/heads/'.length), 512);
	} catch {
		throw new HttpError(403, 'The publisher repository default branch could not be verified.');
	}
}
