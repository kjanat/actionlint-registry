import type { Authorization, Identity, Receipt, Submission } from '#model';
import { HttpError, object, sourceIdentity, submission, text } from '#model';

type Binding = string | number | null;
export interface Database {
	query(sql: string, ...bindings: Binding[]): unknown[];
	transaction<T>(run: () => T): T;
}

// The validator at this revision rejected components when its sample did not invoke them.
const retiredComponentValidatorCommit = '7e9a88157104ec3411a99c9189b4322869548767';

const schema = `
CREATE TABLE IF NOT EXISTS submissions (
 id TEXT PRIMARY KEY, publisher TEXT NOT NULL, version_key TEXT NOT NULL UNIQUE,
 body_hash TEXT NOT NULL, receipt TEXT NOT NULL, status TEXT NOT NULL,
 created INTEGER NOT NULL, lease_id TEXT, lease_owner TEXT, lease_until INTEGER,
 attempts INTEGER NOT NULL DEFAULT 0, detail TEXT
);
CREATE INDEX IF NOT EXISTS pending ON submissions(status, created);
CREATE INDEX IF NOT EXISTS publisher_status ON submissions(publisher, status);
CREATE TABLE IF NOT EXISTS replay (token_key TEXT PRIMARY KEY, body_hash TEXT NOT NULL, submission_id TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS rates (publisher TEXT NOT NULL, hour INTEGER NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(publisher, hour));
CREATE TABLE IF NOT EXISTS dispatch_outbox (
 submission_id TEXT PRIMARY KEY, next_attempt INTEGER NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0, expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS dispatch_due ON dispatch_outbox(next_attempt);
CREATE TABLE IF NOT EXISTS submission_recoveries (
 id INTEGER PRIMARY KEY, submission_id TEXT NOT NULL, recovered_at INTEGER NOT NULL,
 publisher_identity TEXT NOT NULL, previous_lease_owner TEXT
);
CREATE TABLE IF NOT EXISTS component_rejection_revalidations (
 submission_id TEXT NOT NULL, validator_commit TEXT NOT NULL,
 PRIMARY KEY(submission_id, validator_commit)
);
`;

function row(value: unknown): Record<string, unknown> {
	return object(value);
}
function count(value: unknown): number {
	const n = row(value).n;
	if (typeof n !== 'number') throw new Error('The database returned an invalid count.');
	return n;
}
function versionKey(identity: Identity, tag: string, source: string): string {
	return JSON.stringify([identity.issuer, identity.repository_id, tag, source]);
}
interface SubmissionStatus {
	id: string;
	status: 'pending' | 'validating' | 'published' | 'rejected' | 'failed';
	detail?: string;
	validator_run?: string;
	retry_at?: string;
}

function response(value: Record<string, unknown>): SubmissionStatus {
	const status = value.status;
	if (
		status !== 'pending' && status !== 'validating' && status !== 'published' && status !== 'rejected'
		&& status !== 'failed'
	) {
		throw new Error('The database returned an invalid submission status.');
	}
	const result: SubmissionStatus = { id: text(value.id), status };
	if (status === 'pending' && typeof value.lease_until === 'number') {
		result.retry_at = new Date(value.lease_until * 1000).toISOString();
	}
	// Stored detail may contain raw validator output. Public responses use only
	// canned messages and a URL derived from the authenticated validator identity.
	if (status === 'rejected' || status === 'failed') {
		result.detail = status === 'rejected'
			? 'The release failed admission checks. See the validator run for details.'
			: 'The validator retry limit was reached. Resubmit identical metadata with a fresh publisher token to retry.';
	}
	if (status !== 'published' && typeof value.lease_owner === 'string') {
		const owner = object(JSON.parse(value.lease_owner));
		if (
			owner.issuer === 'https://token.actions.githubusercontent.com'
			&& typeof owner.repository === 'string'
			&& /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u.test(owner.repository)
			&& typeof owner.run_id === 'string'
			&& /^[1-9][0-9]*:[1-9][0-9]*$/u.test(owner.run_id)
		) {
			const [run, attempt] = owner.run_id.split(':');
			result.validator_run = `https://github.com/${owner.repository}/actions/runs/${run}/attempts/${attempt}`;
		}
	}
	return result;
}

/** All state transitions run in one SQLite transaction; no awaits inside a transition. */
export class InboxStore {
	constructor(private readonly db: Database) {
		db.query(schema);
	}

	submit(
		s: Submission,
		auth: Authorization,
		hash: string,
		now: number,
	): SubmissionStatus {
		return this.db.transaction(() => {
			this.db.query('DELETE FROM replay WHERE expires < ?', now - 60);
			this.db.query(
				'DELETE FROM rates WHERE hour < ?',
				Math.floor(now / 3600) - 48,
			);
			const publisher = JSON.stringify([
				auth.identity.issuer,
				auth.identity.repository_id,
			]);
			const version = versionKey(auth.identity, s.tag, sourceIdentity(s));
			const token = JSON.stringify([auth.identity.issuer, auth.jti]);
			const replay = this.db.query(
				'SELECT body_hash, submission_id FROM replay WHERE token_key = ?',
				token,
			)[0];
			if (replay !== undefined) {
				const prior = row(replay);
				if (prior.body_hash !== hash) {
					throw new HttpError(
						409,
						'This OIDC token has already been used for a different submission.',
					);
				}
				return response(
					row(
						this.db.query(
							'SELECT id, status, lease_owner FROM submissions WHERE id = ?',
							text(prior.submission_id),
						)[0],
					),
				);
			}
			const hour = Math.floor(now / 3600);
			const rate = this.db.query(
				'SELECT count AS n FROM rates WHERE publisher = ? AND hour = ?',
				publisher,
				hour,
			)[0];
			if (rate !== undefined && count(rate) >= 30) {
				throw new HttpError(429, 'The publisher hourly quota has been exceeded.');
			}
			const previous = this.db.query(
				'SELECT id, status, body_hash, lease_owner, receipt FROM submissions WHERE version_key = ?',
				version,
			)[0] ?? this.legacyOCI(s, auth.identity);
			if (previous !== undefined) {
				const prior = row(previous);
				if (prior.body_hash !== hash) {
					throw new HttpError(
						409,
						'This version is already bound to different submission bytes.',
					);
				}
				const previousReceipt = object(JSON.parse(text(prior.receipt, 32 << 10)));
				const previousIdentity = object(previousReceipt.identity);
				const refreshedDefaultBranch = typeof previousIdentity.default_branch === 'string'
					&& auth.identity.default_branch !== undefined
					&& previousIdentity.default_branch !== auth.identity.default_branch;
				const obsoleteBranchRejection = prior.status === 'rejected'
					&& refreshedDefaultBranch;
				const retiredComponentRejection = prior.status === 'rejected' && s.kind === 'component'
					&& this.reserveRetiredComponentRevalidation(prior);
				if (prior.status === 'failed' || obsoleteBranchRejection || retiredComponentRejection) {
					this.checkPendingQuota(publisher);
					this.db.query(
						'INSERT INTO submission_recoveries (submission_id,recovered_at,publisher_identity,previous_lease_owner) VALUES (?,?,?,?)',
						text(prior.id),
						now,
						JSON.stringify(auth.identity),
						prior.lease_owner === null ? null : text(prior.lease_owner),
					);
					this.db.query(
						"UPDATE submissions SET status='pending',attempts=0,lease_id=NULL,lease_owner=NULL,lease_until=NULL,detail=NULL WHERE id=?",
						text(prior.id),
					);
					if (refreshedDefaultBranch) {
						const refreshedReceipt: Receipt = {
							schema_version: 1,
							id: text(prior.id),
							submission: s,
							identity: auth.identity,
							authorized_at: new Date(now * 1000).toISOString(),
						};
						this.db.query(
							'UPDATE submissions SET receipt=? WHERE id=?',
							JSON.stringify(refreshedReceipt),
							text(prior.id),
						);
					}
					this.db.query(
						'INSERT INTO dispatch_outbox (submission_id,next_attempt,expires) VALUES (?,?,?) ON CONFLICT(submission_id) DO UPDATE SET next_attempt=excluded.next_attempt,attempts=0,expires=excluded.expires',
						text(prior.id),
						now,
						now + 3600,
					);
				} else if (prior.status === 'pending') {
					// A fresh authenticated retry can repair a notification that was
					// exhausted, expired, or delivered without a consumer claiming it.
					// Keep active backoff intact; token replays return above this path.
					this.db.query(
						'INSERT INTO dispatch_outbox (submission_id,next_attempt,expires) VALUES (?,?,?) ON CONFLICT(submission_id) DO UPDATE SET next_attempt=excluded.next_attempt,attempts=0,expires=excluded.expires WHERE dispatch_outbox.expires<=?',
						text(prior.id),
						now,
						now + 3600,
						now,
					);
				}
				this.db.query(
					'INSERT INTO replay VALUES (?, ?, ?, ?)',
					token,
					hash,
					text(prior.id),
					auth.expires,
				);
				this.db.query(
					'INSERT INTO rates VALUES (?,?,1) ON CONFLICT(publisher,hour) DO UPDATE SET count=count+1',
					publisher,
					hour,
				);
				return this.status(text(prior.id));
			}
			this.checkPendingQuota(publisher);
			const id = crypto.randomUUID();
			const receipt: Receipt = {
				schema_version: 1,
				id,
				submission: s,
				identity: auth.identity,
				authorized_at: new Date(now * 1000).toISOString(),
			};
			this.db.query(
				"INSERT INTO submissions (id,publisher,version_key,body_hash,receipt,status,created) VALUES (?,?,?,?,?,'pending',?)",
				id,
				publisher,
				version,
				hash,
				JSON.stringify(receipt),
				now,
			);
			this.db.query(
				'INSERT INTO dispatch_outbox (submission_id,next_attempt,expires) VALUES (?,?,?)',
				id,
				now,
				now + 3600,
			);
			this.db.query(
				'INSERT INTO replay VALUES (?, ?, ?, ?)',
				token,
				hash,
				id,
				auth.expires,
			);
			this.db.query(
				'INSERT INTO rates VALUES (?,?,1) ON CONFLICT(publisher,hour) DO UPDATE SET count=count+1',
				publisher,
				hour,
			);
			return { id, status: 'pending' };
		});
	}

	private reserveRetiredComponentRevalidation(previous: Record<string, unknown>): boolean {
		if (typeof previous.lease_owner !== 'string') return false;
		const validator = object(JSON.parse(previous.lease_owner));
		if (validator.commit !== retiredComponentValidatorCommit) return false;
		return this.db.query(
			'INSERT INTO component_rejection_revalidations (submission_id,validator_commit) VALUES (?,?) ON CONFLICT DO NOTHING RETURNING submission_id',
			text(previous.id),
			retiredComponentValidatorCommit,
		).length === 1;
	}

	private legacyOCI(s: Submission, identity: Identity): Record<string, unknown> | undefined {
		if (s.schema_version !== 2 || s.artifact.type !== 'oci') return;
		// Earlier workers keyed OCI by repository. Reuse an identical root's
		// receipt and lease, while leaving different roots as separate candidates.
		const source = JSON.stringify({ type: 'oci', name: s.artifact.reference.split('@sha256:')[0] });
		const value = this.db.query(
			'SELECT id, status, body_hash, lease_owner, receipt FROM submissions WHERE version_key = ?',
			versionKey(identity, s.tag, source),
		)[0];
		if (value === undefined) return;
		const previous = row(value);
		const stored = submission(object(JSON.parse(text(previous.receipt, 32 << 10))).submission);
		if (
			stored.schema_version === 2 && stored.artifact.type === 'oci'
			&& stored.artifact.reference === s.artifact.reference
		) {
			return previous;
		}
	}

	private checkPendingQuota(publisher: string): void {
		if (
			count(
				this.db.query(
					"SELECT count(*) AS n FROM submissions WHERE publisher = ? AND status IN ('pending', 'validating')",
					publisher,
				)[0],
			) >= 10
			|| count(
				this.db.query(
					"SELECT count(*) AS n FROM submissions WHERE status IN ('pending', 'validating')",
				)[0],
			) >= 1000
		) {
			throw new HttpError(429, 'The inbox pending quota has been exceeded.');
		}
	}

	claim(
		identity: Identity,
		now: number,
	): { claim: null | { receipt: unknown; lease_id: string } } {
		return this.db.transaction(() => {
			this.db.query(
				"UPDATE submissions SET status='failed', detail='The validator retry limit has been reached.' WHERE status='validating' AND lease_until <= ? AND attempts >= 3",
				now,
			);
			const next = this.db.query(
				"SELECT id, receipt FROM submissions WHERE (status='pending' AND (lease_until IS NULL OR lease_until <= ?)) OR (status='validating' AND lease_until <= ? AND attempts < 3) ORDER BY created,id LIMIT 1",
				now,
				now,
			)[0];
			if (next === undefined) return { claim: null };
			const value = row(next);
			const lease = crypto.randomUUID();
			this.db.query(
				"UPDATE submissions SET status='validating', lease_id=?, lease_owner=?, lease_until=?, attempts=attempts+1 WHERE id=?",
				lease,
				JSON.stringify(identity),
				now + 3600,
				text(value.id),
			);
			this.db.query('DELETE FROM dispatch_outbox WHERE submission_id=?', text(value.id));
			return {
				claim: {
					receipt: JSON.parse(text(value.receipt, 16384)),
					lease_id: lease,
				},
			};
		});
	}

	complete(
		id: string,
		identity: Identity,
		lease: string,
		status: 'published' | 'rejected',
		detail: string | undefined,
		now: number,
	): SubmissionStatus {
		return this.db.transaction(() => {
			const found = this.db.query(
				'SELECT id,status,lease_id,lease_owner,lease_until FROM submissions WHERE id=?',
				id,
			)[0];
			if (found === undefined) throw new HttpError(404, 'The requested submission does not exist.');
			const value = row(found);
			if (
				value.lease_id !== lease
				|| value.lease_owner !== JSON.stringify(identity)
			) {
				throw new HttpError(403, 'The lease owner does not match this validator run.');
			}
			if (value.status === status) return response(value);
			if (
				value.status !== 'validating'
				|| typeof value.lease_until !== 'number'
				|| value.lease_until <= now
			) {
				throw new HttpError(409, 'The lease has expired or the submission has already completed.');
			}
			this.db.query(
				'UPDATE submissions SET status=?, detail=? WHERE id=?',
				status,
				detail ?? null,
				id,
			);
			return this.status(id);
		});
	}

	status(id: string): SubmissionStatus {
		const found = this.db.query(
			'SELECT id,status,lease_owner,lease_until FROM submissions WHERE id=?',
			id,
		)[0];
		if (found === undefined) throw new HttpError(404, 'The requested submission does not exist.');
		return response(row(found));
	}

	/** Release a failed run for bounded retry without waiting for lease expiry. */
	retry(id: string, identity: Identity, lease: string, now: number): SubmissionStatus {
		return this.db.transaction(() => {
			const found = this.db.query(
				'SELECT id,status,lease_id,lease_owner,lease_until,attempts FROM submissions WHERE id=?',
				id,
			)[0];
			if (found === undefined) throw new HttpError(404, 'The requested submission does not exist.');
			const value = row(found);
			if (value.lease_id !== lease || value.lease_owner !== JSON.stringify(identity)) {
				throw new HttpError(403, 'The lease owner does not match this validator run.');
			}
			// A repeated cleanup request must not postpone a queued retry or undo completion.
			if (value.status !== 'validating') return response(value);
			if (typeof value.lease_until !== 'number' || value.lease_until <= now) {
				throw new HttpError(409, 'The lease has expired.');
			}
			if (typeof value.attempts !== 'number' || value.attempts < 1) {
				throw new Error('The database returned an invalid attempt count.');
			}
			if (value.attempts >= 3) {
				this.db.query("UPDATE submissions SET status='failed' WHERE id=?", id);
			} else {
				const retryAt = now + 60 * 2 ** (value.attempts - 1);
				this.db.query("UPDATE submissions SET status='pending',lease_until=? WHERE id=?", retryAt, id);
				this.db.query(
					'INSERT INTO dispatch_outbox (submission_id,next_attempt,expires) VALUES (?,?,?) ON CONFLICT(submission_id) DO UPDATE SET next_attempt=excluded.next_attempt,attempts=0,expires=excluded.expires',
					id,
					retryAt,
					retryAt + 3600,
				);
			}
			return this.status(id);
		});
	}
}
