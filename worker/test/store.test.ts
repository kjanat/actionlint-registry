import { Database } from 'bun:sqlite';
import { afterEach, expect, test } from 'bun:test';
import { publisher } from '#auth';
import type { Authorization, Identity } from '#model';
import { digest, object, submission, text } from '#model';
import { InboxStore } from '#store';

const open: Database[] = [];
afterEach(() => {
	for (const db of open.splice(0)) db.close();
});
function store(db = new Database(':memory:')): InboxStore {
	open.push(db);
	return new InboxStore({
		query: (sql, ...bindings) => {
			if (sql.includes('CREATE TABLE')) {
				db.run(sql);
				return [];
			}
			return db.query(sql).all(...bindings);
		},
		transaction: (run) => db.transaction(run)(),
	});
}
const s = submission({
	schema_version: 1,
	provider: 'github',
	repository: 'acme/plugin',
	tag: 'v1',
	asset: 'plugin.wasm',
	sha256: 'a'.repeat(64),
	kind: 'core',
});
const identity: Identity = {
	issuer: 'https://token.actions.githubusercontent.com',
	subject: 'repo:acme/plugin:ref:refs/tags/v1',
	repository_id: '10',
	owner_id: '20',
	repository: 'acme/plugin',
	ref: 'refs/tags/v1',
	commit: 'a'.repeat(40),
	workflow: 'acme/plugin/.github/workflows/release.yml@refs/tags/v1',
	run_id: '30:1',
};
const auth: Authorization = { identity, jti: 'one', expires: 10000 };

test('replay is idempotent; changed body or fresh-token digest/kind replacement rejected', async () => {
	const inbox = store();
	const hash = await digest(JSON.stringify(s));
	const accepted = inbox.submit(s, auth, hash, 100);
	expect(inbox.submit(s, auth, hash, 101)).toEqual(accepted);
	const changed = { ...s, sha256: 'b'.repeat(64) };
	expect(() => inbox.submit(changed, auth, 'changed', 102)).toThrow(
		'OIDC token has already been used',
	);
	expect(() => inbox.submit(changed, { ...auth, jti: 'two' }, 'changed', 102)).toThrow(
		'version is already bound',
	);
	expect(() =>
		inbox.submit(
			submission({ ...s, kind: 'component' }),
			{ ...auth, jti: 'three' },
			'changed',
			102,
		)
	).toThrow('version is already bound');
});

test('legacy release keys retain submission identity and leases after source-union upgrades', () => {
	const db = new Database(':memory:');
	const inbox = store(db);
	const accepted = inbox.submit(s, auth, 'original', 100);
	const claim = inbox.claim(identity, 101).claim;
	if (claim === null) throw new Error('missing legacy claim');
	// This is the durable key written before OCI/source unions existed.
	db.query('UPDATE submissions SET version_key=? WHERE id=?').run(
		JSON.stringify([identity.issuer, identity.repository_id, s.tag, 'plugin.wasm']),
		accepted.id,
	);
	expect(inbox.submit(s, { ...auth, jti: 'fresh' }, 'original', 102)).toEqual({
		id: accepted.id,
		status: 'validating',
		validator_run: 'https://github.com/acme/plugin/actions/runs/30/attempts/1',
	});
	expect(() => inbox.submit(submission({ ...s, sha256: 'b'.repeat(64) }), { ...auth, jti: 'changed' }, 'changed', 103))
		.toThrow('version is already bound');
	expect(() =>
		inbox.submit(
			submission({
				schema_version: 2,
				provider: 'github',
				repository: s.repository,
				tag: s.tag,
				kind: 'core',
				artifact: { type: 'release-asset', name: 'plugin.wasm', sha256: 'b'.repeat(64) },
			}),
			{ ...auth, jti: 'changed-schema' },
			'changed-schema',
			104,
		)
	).toThrow('version is already bound');
	expect(inbox.complete(accepted.id, identity, claim.lease_id, 'published', undefined, 105).status).toBe('published');
	expect(db.query('SELECT count(*) AS n FROM submissions').get()).toEqual({ n: 1 });
});

function ociSubmission(value: string) {
	return submission({
		schema_version: 2,
		provider: 'github',
		repository: s.repository,
		tag: s.tag,
		kind: 'manifest',
		artifact: { type: 'oci', reference: `oci://ghcr.io/acme/plugin@sha256:${value}` },
	});
}

test('distinct OCI roots in one repository and tag queue separately; retries keep each identity', async () => {
	const db = new Database(':memory:');
	const inbox = store(db);
	const first = ociSubmission('a'.repeat(64));
	const second = ociSubmission('b'.repeat(64));
	const firstHash = await digest(JSON.stringify(first));
	const secondHash = await digest(JSON.stringify(second));
	const accepted = inbox.submit(first, auth, firstHash, 100);
	const sibling = inbox.submit(second, { ...auth, jti: 'second' }, secondHash, 101);
	expect(sibling.id).not.toBe(accepted.id);
	expect(inbox.submit(first, { ...auth, jti: 'retry-first' }, firstHash, 102).id).toBe(accepted.id);
	expect(inbox.submit(second, { ...auth, jti: 'retry-second' }, secondHash, 103).id).toBe(sibling.id);
	expect(() => inbox.submit(second, auth, secondHash, 104)).toThrow('OIDC token has already been used');
	const changed = submission({ ...first, kind: 'component' });
	expect(() => inbox.submit(changed, { ...auth, jti: 'changed-kind' }, 'changed', 105)).toThrow(
		'version is already bound',
	);
	expect(db.query('SELECT count(*) AS n FROM submissions').get()).toEqual({ n: 2 });
});

test('legacy OCI repository keys retain leases without blocking sibling root digests', async () => {
	const db = new Database(':memory:');
	const inbox = store(db);
	const first = ociSubmission('a'.repeat(64));
	const hash = await digest(JSON.stringify(first));
	const accepted = inbox.submit(first, auth, hash, 100);
	const claim = inbox.claim(identity, 101).claim;
	if (claim === null) throw new Error('missing legacy OCI claim');
	db.query('UPDATE submissions SET version_key=? WHERE id=?').run(
		JSON.stringify([
			identity.issuer,
			identity.repository_id,
			first.tag,
			JSON.stringify({ type: 'oci', name: 'oci://ghcr.io/acme/plugin' }),
		]),
		accepted.id,
	);
	expect(inbox.submit(first, { ...auth, jti: 'retry' }, hash, 102)).toEqual({
		id: accepted.id,
		status: 'validating',
		validator_run: 'https://github.com/acme/plugin/actions/runs/30/attempts/1',
	});
	const second = ociSubmission('b'.repeat(64));
	const sibling = inbox.submit(second, { ...auth, jti: 'sibling' }, await digest(JSON.stringify(second)), 103);
	expect(sibling.id).not.toBe(accepted.id);
	expect(() =>
		inbox.submit(submission({ ...first, kind: 'component' }), { ...auth, jti: 'changed-kind' }, 'changed', 104)
	)
		.toThrow('version is already bound');
	expect(inbox.complete(accepted.id, identity, claim.lease_id, 'published', undefined, 105).status).toBe('published');
	expect(db.query('SELECT count(*) AS n FROM submissions').get()).toEqual({ n: 2 });
});

test('claims have owner/run-specific leases; completion is idempotent', () => {
	const inbox = store();
	const accepted = inbox.submit(s, auth, 'hash', 100);
	const claim = inbox.claim(identity, 101).claim;
	if (!claim) throw new Error('missing claim');
	expect(inbox.status(accepted.id).validator_run).toBe('https://github.com/acme/plugin/actions/runs/30/attempts/1');
	expect(inbox.claim(identity, 102).claim).toBeNull();
	expect(() =>
		inbox.complete(
			accepted.id,
			{ ...identity, run_id: 'other' },
			claim.lease_id,
			'published',
			undefined,
			103,
		)
	).toThrow('lease owner');
	expect(
		inbox.complete(
			accepted.id,
			{ ...identity },
			claim.lease_id,
			'published',
			'private detail',
			103,
		).status,
	).toBe('published');
	expect(
		inbox.complete(
			accepted.id,
			identity,
			claim.lease_id,
			'published',
			undefined,
			2000,
		).status,
	).toBe('published');
	expect(inbox.status(accepted.id)).toEqual({
		id: accepted.id,
		status: 'published',
	});
});

// Exercise retry backoff, repeated cleanup and the retry cap through Worker SQL.
// A failed run must release its claim without giving stale validators authority.
test('failed runs retry after bounded backoff and stale owners cannot complete', () => {
	const db = new Database(':memory:');
	const inbox = store(db);
	const accepted = inbox.submit(s, auth, 'hash', 100);
	const first = inbox.claim(identity, 101).claim;
	if (!first) throw new Error('missing first claim');
	expect(() => inbox.retry(accepted.id, { ...identity, run_id: '31:1' }, first.lease_id, 102)).toThrow('lease owner');
	const retried = inbox.retry(accepted.id, identity, first.lease_id, 102);
	expect(retried.status).toBe('pending');
	expect(retried.retry_at).toBe(new Date(162000).toISOString());
	expect(retried.validator_run).toBe('https://github.com/acme/plugin/actions/runs/30/attempts/1');
	expect(inbox.retry(accepted.id, identity, first.lease_id, 103)).toEqual(retried);
	expect(inbox.claim(identity, 161).claim).toBeNull();
	expect(db.query('SELECT next_attempt FROM dispatch_outbox').all()).toEqual([{ next_attempt: 162 }]);
	const second = inbox.claim({ ...identity, run_id: '31:1' }, 162).claim;
	if (!second) throw new Error('missing second claim');
	expect(() => inbox.retry(accepted.id, identity, first.lease_id, 163)).toThrow('lease owner');
	expect(() => inbox.complete(accepted.id, identity, first.lease_id, 'published', undefined, 163)).toThrow(
		'lease owner',
	);
	expect(inbox.retry(accepted.id, { ...identity, run_id: '31:1' }, second.lease_id, 163).retry_at)
		.toBe(new Date(283000).toISOString());
	expect(inbox.claim(identity, 282).claim).toBeNull();
	const third = inbox.claim(identity, 283).claim;
	if (!third) throw new Error('missing third claim');
	expect(inbox.retry(accepted.id, identity, third.lease_id, 284).status).toBe('failed');
	expect(inbox.claim(identity, 10000).claim).toBeNull();
	expect(db.query('SELECT submission_id FROM dispatch_outbox').all()).toEqual([]);
});

test('expired lease cannot complete; three expired attempts terminate', () => {
	const inbox = store();
	const accepted = inbox.submit(s, auth, 'hash', 100);
	const first = inbox.claim(identity, 100).claim;
	if (!first) throw new Error('missing claim');
	expect(() =>
		inbox.complete(
			accepted.id,
			identity,
			first.lease_id,
			'published',
			undefined,
			3700,
		)
	).toThrow('expired');
	expect(inbox.claim(identity, 3700).claim).not.toBeNull();
	expect(inbox.claim(identity, 7300).claim).not.toBeNull();
	expect(inbox.claim(identity, 10900).claim).toBeNull();
	expect(inbox.status(accepted.id).status).toBe('failed');
});

test('fresh publisher authorization recovers identical failed submissions with a new lease and durable wakeup', () => {
	const db = new Database(':memory:');
	const inbox = store(db);
	const authorization = { ...auth, expires: 20000 };
	const accepted = inbox.submit(s, authorization, 'hash', 100);
	const first = inbox.claim(identity, 100).claim;
	if (!first) throw new Error('missing claim');
	inbox.claim(identity, 3700);
	inbox.claim(identity, 7300);
	inbox.claim(identity, 10900);
	expect(inbox.status(accepted.id)).toEqual({
		id: accepted.id,
		status: 'failed',
		detail: 'The validator retry limit was reached. Resubmit identical metadata with a fresh publisher token to retry.',
		validator_run: 'https://github.com/acme/plugin/actions/runs/30/attempts/1',
	});
	expect(inbox.submit(s, authorization, 'hash', 10901).status).toBe('failed');
	const changedDigest = submission({
		schema_version: 1,
		provider: 'github',
		repository: 'acme/plugin',
		tag: 'v1',
		asset: 'plugin.wasm',
		sha256: 'b'.repeat(64),
		kind: 'core',
	});
	expect(() => inbox.submit(changedDigest, { ...authorization, jti: 'new' }, 'changed', 10901))
		.toThrow('version is already bound');
	const recovered = inbox.submit(s, { ...authorization, jti: 'new' }, 'hash', 10901);
	expect(recovered).toEqual({ id: accepted.id, status: 'pending' });
	expect(db.query('SELECT submission_id FROM dispatch_outbox').all()).toEqual([{ submission_id: accepted.id }]);
	expect(db.query('SELECT submission_id FROM submission_recoveries').all()).toEqual([{ submission_id: accepted.id }]);
	expect(() => inbox.complete(accepted.id, identity, first.lease_id, 'published', undefined, 10902)).toThrow(
		'lease owner',
	);
	const next = inbox.claim(identity, 10902).claim;
	if (!next) throw new Error('missing recovered claim');
	expect(next.lease_id).not.toBe(first.lease_id);
	expect(next.receipt).toEqual(first.receipt);
	expect(inbox.complete(accepted.id, identity, next.lease_id, 'published', undefined, 10903).status).toBe('published');
});

test('rejection is immediate and terminal; public failure details cannot expose validator output', () => {
	const inbox = store();
	const accepted = inbox.submit(s, auth, 'hash', 100);
	const claim = inbox.claim(identity, 101).claim;
	if (!claim) throw new Error('missing claim');
	const rejected = inbox.complete(accepted.id, identity, claim.lease_id, 'rejected', 'secret validator text', 102);
	expect(rejected.status).toBe('rejected');
	expect(rejected.detail).toBe('The release failed admission checks. See the validator run for details.');
	expect(rejected.validator_run).toBe('https://github.com/acme/plugin/actions/runs/30/attempts/1');
	expect(JSON.stringify(inbox.status(accepted.id))).not.toContain('secret validator text');
	expect(inbox.submit(s, { ...auth, jti: 'new' }, 'hash', 103)).toEqual(rejected);
	expect(inbox.claim(identity, 104).claim).toBeNull();
});

test('fresh publisher authorization revalidates a retired component validator rejection only once', () => {
	const retiredValidator = { ...identity, commit: '7e9a88157104ec3411a99c9189b4322869548767' };
	const inbox = store();
	const component = submission({ ...s, kind: 'component' });
	const original = inbox.submit(component, auth, 'original', 100);
	const first = inbox.claim(retiredValidator, 101).claim;
	if (!first) throw new Error('missing original claim');
	inbox.complete(original.id, retiredValidator, first.lease_id, 'rejected', 'old compatibility check', 102);
	expect(inbox.submit(component, auth, 'original', 103).status).toBe('rejected');
	const fresh = { ...auth, jti: 'fresh' };
	expect(() => inbox.submit(component, fresh, 'changed', 104)).toThrow('different submission bytes');
	expect(inbox.submit(component, fresh, 'original', 105)).toEqual(original);
	const second = inbox.claim(retiredValidator, 106).claim;
	if (!second) throw new Error('missing revalidation claim');
	expect(second.receipt).toEqual(first.receipt);
	expect(second.lease_id).not.toBe(first.lease_id);
	inbox.complete(original.id, retiredValidator, second.lease_id, 'rejected', 'second denial', 107);
	expect(inbox.submit(component, { ...auth, jti: 'again' }, 'original', 108).status).toBe('rejected');
	expect(inbox.claim(identity, 109).claim).toBeNull();

	for (const [candidate, validator] of [[s, retiredValidator], [component, identity]] as const) {
		const other = store();
		const accepted = other.submit(candidate, auth, 'original', 100);
		const claim = other.claim(validator, 101).claim;
		if (!claim) throw new Error('missing claim');
		other.complete(accepted.id, validator, claim.lease_id, 'rejected', 'permanent denial', 102);
		expect(other.submit(candidate, fresh, 'original', 103).status).toBe('rejected');
	}
});

test('a failed-run recovery preserves the one revalidation after a component rejection', () => {
	const db = new Database(':memory:');
	const inbox = store(db);
	const validator = { ...identity, commit: '7e9a88157104ec3411a99c9189b4322869548767' };
	const component = submission({ ...s, kind: 'component' });
	const authorization = { ...auth, expires: 20000 };
	const original = inbox.submit(component, authorization, 'original', 100);
	for (const now of [101, 3701, 7301, 10901]) inbox.claim(validator, now);
	expect(inbox.status(original.id).status).toBe('failed');
	expect(inbox.submit(component, { ...authorization, jti: 'retry-failure' }, 'original', 10902)).toEqual(original);
	const recoveries = db.query('SELECT * FROM submission_recoveries WHERE submission_id=? ORDER BY id');
	const initialHistory = recoveries.all(original.id);
	expect(initialHistory).toHaveLength(1);
	const retry = inbox.claim(validator, 10903).claim;
	if (!retry) throw new Error('missing failure recovery claim');
	inbox.complete(original.id, validator, retry.lease_id, 'rejected', 'first rejection', 10904);
	expect(inbox.submit(component, { ...authorization, jti: 'revalidate' }, 'original', 10905)).toEqual(original);
	const revalidation = inbox.claim(validator, 10906).claim;
	if (!revalidation) throw new Error('missing revalidation claim');
	inbox.complete(original.id, validator, revalidation.lease_id, 'rejected', 'second rejection', 10907);
	expect(inbox.submit(component, { ...authorization, jti: 'again' }, 'original', 10908).status).toBe('rejected');
	expect(inbox.claim(validator, 10909).claim).toBeNull();
	const history = recoveries.all(original.id);
	expect(history).toHaveLength(2);
	expect(history[0]).toEqual(initialHistory[0]);
});

test('a renamed default branch refreshes only terminal unpublished authorization and reruns admission', () => {
	for (const state of ['rejected', 'failed', 'published', 'validating'] as const) {
		const inbox = store();
		const branchIdentity = (branch: string): Identity => ({
			...identity,
			default_branch: branch,
			ref: `refs/heads/${branch}`,
			workflow: `acme/plugin/.github/workflows/release.yml@refs/heads/${branch}`,
		});
		const initial = { ...auth, identity: branchIdentity('previous'), expires: 20000 };
		const fresh = { ...initial, identity: branchIdentity('current'), jti: 'fresh' };
		const accepted = inbox.submit(s, initial, 'hash', 100);
		const first = inbox.claim(identity, 101).claim;
		if (!first) throw new Error('missing first claim');
		if (state === 'failed') {
			inbox.claim(identity, 3701);
			inbox.claim(identity, 7301);
			inbox.claim(identity, 10901);
		} else if (state !== 'validating') {
			inbox.complete(accepted.id, identity, first.lease_id, state, 'artifact validation failed', 102);
		}
		expect(inbox.submit(s, initial, 'hash', 10902).status).toBe(state);
		const recovery = { ...fresh, jti: 'recovery' };
		expect(() => inbox.submit(s, recovery, 'changed', 10903)).toThrow('different submission bytes');
		const result = inbox.submit(s, recovery, 'hash', 10903);
		if (state === 'published' || state === 'validating') {
			expect(result.status).toBe(state);
			continue;
		}
		expect(result.status).toBe('pending');
		expect(inbox.submit(s, recovery, 'hash', 10904)).toEqual(result);
		expect(() => inbox.complete(accepted.id, identity, first.lease_id, 'published', undefined, 10904)).toThrow(
			'lease owner',
		);
		const next = inbox.claim(identity, 10904).claim;
		if (!next) throw new Error('missing refreshed claim');
		expect(object(next.receipt).identity).toEqual(recovery.identity);
		expect(object(next.receipt).submission).toEqual(object(first.receipt).submission);
		expect(object(next.receipt).authorized_at).not.toBe(object(first.receipt).authorized_at);
		// A changed authorization only queues the same bytes; artifact rejection still wins.
		expect(inbox.complete(accepted.id, identity, next.lease_id, 'rejected', 'artifact validation failed', 10905).status)
			.toBe('rejected');
		expect(inbox.submit(s, { ...recovery, jti: 'same-default' }, 'hash', 10906).status).toBe('rejected');
	}
});

test('renamed default branch recovery retains pending quota and does not consume rejected tokens', () => {
	const inbox = store();
	const previousIdentity = { ...identity, default_branch: 'previous', ref: 'refs/heads/previous' };
	const initial = { ...auth, identity: previousIdentity };
	const accepted = inbox.submit(s, initial, 'hash', 100);
	const first = inbox.claim(identity, 101).claim;
	if (!first) throw new Error('missing first claim');
	inbox.complete(accepted.id, identity, first.lease_id, 'rejected', undefined, 102);
	for (let i = 0; i < 10; i++) {
		inbox.submit({ ...s, tag: `other${i}` }, { ...auth, jti: `other${i}` }, `other${i}`, 103);
	}
	const fresh = {
		...auth,
		jti: 'recovery',
		identity: { ...identity, default_branch: 'current', ref: 'refs/heads/current' },
	};
	expect(() => inbox.submit(s, fresh, 'hash', 104)).toThrow('pending quota');
	expect(inbox.status(accepted.id).status).toBe('rejected');
	const other = inbox.claim(identity, 105).claim;
	if (!other) throw new Error('missing other claim');
	inbox.complete(text(object(other.receipt).id), identity, other.lease_id, 'published', undefined, 106);
	expect(inbox.submit(s, fresh, 'hash', 107).status).toBe('pending');
});

test('failed recovery cannot exceed pending quota or consume its token on a rejected transaction', () => {
	const db = new Database(':memory:');
	const inbox = store(db);
	const accepted = inbox.submit(s, auth, 'hash', 100);
	for (const now of [100, 3700, 7300, 10900]) inbox.claim(identity, now);
	for (let i = 0; i < 10; i++) {
		inbox.submit({ ...s, tag: `other${i}` }, { ...auth, jti: `other${i}` }, `other${i}`, 10901);
	}
	expect(() => inbox.submit(s, { ...auth, jti: 'recovery' }, 'hash', 10902)).toThrow('pending quota');
	expect(inbox.status(accepted.id).status).toBe('failed');
	expect(db.query('SELECT submission_id FROM submission_recoveries').all()).toEqual([]);
	const claim = inbox.claim(identity, 10903).claim;
	if (!claim) throw new Error('missing claim');
	inbox.complete(text(object(claim.receipt).id), identity, claim.lease_id, 'published', undefined, 10904);
	expect(inbox.submit(s, { ...auth, jti: 'recovery' }, 'hash', 10905).status).toBe('pending');
});

test('pending quota and fresh-token hourly quota are bounded', () => {
	const inbox = store();
	for (let i = 0; i < 10; i++) {
		inbox.submit(
			{ ...s, tag: `v${i}` },
			{ ...auth, jti: `token${i}` },
			`hash${i}`,
			100,
		);
	}
	expect(() =>
		inbox.submit(
			{ ...s, tag: 'v11' },
			{ ...auth, jti: 'token11' },
			'hash11',
			100,
		)
	).toThrow('pending quota');
	const second = store();
	for (let i = 0; i < 30; i++) {
		second.submit(s, { ...auth, jti: `token${i}` }, 'hash', 100);
	}
	expect(() => second.submit(s, { ...auth, jti: 'token31' }, 'hash', 100)).toThrow('hourly quota');
});

test('generated receipt matches the Go admission protocol fixture', async () => {
	const fixture = object(
		JSON.parse(
			await Bun.file(
				new URL(
					'../../internal/registry/testdata/github-receipt.json',
					import.meta.url,
				),
			).text(),
		),
	);
	const input = submission(fixture.submission);
	const expected = object(fixture.identity);
	const authorized = await publisher(
		{
			iss: text(expected.issuer),
			sub: text(expected.subject),
			repository_id: expected.repository_id,
			repository_owner_id: expected.owner_id,
			repository: expected.repository,
			ref: expected.ref,
			sha: expected.commit,
			workflow_ref: expected.workflow,
			run_id: '1',
			run_attempt: '1',
			repository_visibility: 'public',
			ref_type: 'tag',
			event_name: 'push',
			jti: 'fixture',
			iat: 1767225600,
			exp: 1767225900,
		},
		input,
	);
	const inbox = store();
	inbox.submit(
		input,
		authorized,
		await digest(JSON.stringify(input)),
		1767225600,
	);
	const claim = inbox.claim(identity, 1767225601).claim;
	if (!claim) throw new Error('missing fixture claim');
	const generated = object(claim.receipt);
	expect(new Date(text(generated.authorized_at)).getTime()).toBe(
		new Date(text(fixture.authorized_at)).getTime(),
	);
	expect(
		object({
			...generated,
			id: fixture.id,
			authorized_at: fixture.authorized_at,
		}),
	).toEqual(fixture);
});
