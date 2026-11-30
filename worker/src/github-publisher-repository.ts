import type { Identity } from '#model';
import { HttpError, object, text } from '#model';

export type PublisherRepositoryFetch = (request: Request) => Promise<Response>;

export async function resolvePublisherDefaultBranch(
	identity: Identity,
	fetchRepository: PublisherRepositoryFetch = request => fetch(request),
): Promise<string> {
	try {
		const response = await fetchRepository(new Request(
			`https://api.github.com/repos/${identity.repository}`,
			{
				redirect: 'manual',
				signal: AbortSignal.timeout(5000),
				headers: {
					accept: 'application/vnd.github+json',
					'user-agent': 'actionlint-registry',
					'x-github-api-version': '2026-03-10',
				},
			},
		));
		if (response.status !== 200 || response.body === null) {
			await response.body?.cancel();
			throw new Error('Repository lookup failed');
		}
		const reader = response.body.getReader();
		const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
		let bytes = 0;
		let document = '';
		try {
			for (;;) {
				const chunk = await reader.read();
				if (chunk.done) break;
				bytes += chunk.value.byteLength;
				if (bytes > 65536) {
					await reader.cancel();
					throw new Error('Repository response exceeds limit');
				}
				document += decoder.decode(chunk.value, { stream: true });
			}
			document += decoder.decode();
		} finally {
			reader.releaseLock();
		}
		const repository = object(JSON.parse(document));
		const owner = object(repository.owner);
		if (
			repository.private !== false
			|| !Number.isSafeInteger(repository.id) || String(repository.id) !== identity.repository_id
			|| !Number.isSafeInteger(owner.id) || String(owner.id) !== identity.owner_id
			|| text(repository.full_name, 256).toLowerCase() !== identity.repository
		) throw new Error('Repository identity disagrees with publisher');
		return text(repository.default_branch, 512);
	} catch {
		throw new HttpError(403, 'The publisher repository default branch could not be verified.');
	}
}
