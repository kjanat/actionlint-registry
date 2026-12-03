import { DurableObject } from 'cloudflare:workers';
import type { PendingActionBumpDeploymentReviewHold } from '#action-bump-deployment-review';
import {
	actionBumpDeploymentReviewHoldsDurableObjectName,
	actionBumpDeploymentReviewRecheckIntervalSeconds,
	PendingActionBumpDeploymentReviewHoldStore,
	recheckPendingActionBumpDeploymentReviewHolds,
} from '#action-bump-deployment-review';
import type { Policy } from '#auth';
import { bearer, consumer, publisher, verify } from '#auth';
import type { DeploymentProtectionRuleRequest } from '#deployment-protection-rule';
import { actionBumpDeploymentEnvironment } from '#deployment-protection-rule';
import { embeddedActionMajorVersionOfDeployedWorker } from '#embedded-action-major-version-of-deployed-worker';
import type { DeploymentProtectionRuleReview } from '#github-app';
import {
	DeploymentProtectionRuleReviewFailure,
	dispatchAdmission,
	submitDeploymentProtectionRuleReview,
} from '#github-app';
import type { GitHubWebhookConfig } from '#github-webhook';
import { handleGitHubWebhookDelivery, processDeploymentReview } from '#github-webhook';
import { errorResponse, githubWebhookPath, json, preflight } from '#http';
import { body, digest, exactKeys, HttpError, object, submission, text } from '#model';
import { DispatchOutbox, dispatchNotification, submitWithWakeup } from '#outbox';
import type { Database } from '#store';
import { InboxStore } from '#store';

type DeploymentReviewMessage =
	| { kind: 'request'; request: DeploymentProtectionRuleRequest }
	| { kind: 'verdict'; review: DeploymentProtectionRuleReview };

interface Env extends Policy, GitHubWebhookConfig {
	DEPLOYMENT_REVIEWS: Queue<DeploymentReviewMessage>;
	INBOX: DurableObjectNamespace<PublicationInbox>;
	ACTION_BUMP_DEPLOYMENT_REVIEW_HOLDS: DurableObjectNamespace<ActionBumpDeploymentReviewHolds>;
}

function durableObjectDatabase(ctx: DurableObjectState): Database {
	return {
		query: (sql, ...bindings) => ctx.storage.sql.exec(sql, ...bindings).toArray(),
		transaction: (run) => ctx.storage.transactionSync(run),
	};
}

async function scheduleAlarmUnlessAnEarlierAlarmIsPending(ctx: DurableObjectState, timestamp: number): Promise<void> {
	await ctx.blockConcurrencyWhile(async () => {
		const current = await ctx.storage.getAlarm();
		if (current === null || timestamp < current) {
			await ctx.storage.setAlarm(timestamp);
		}
	});
}

export class PublicationInbox extends DurableObject<Env> {
	private readonly store: InboxStore;
	private readonly outbox: DispatchOutbox;
	constructor(ctx: DurableObjectState, env: Env) {
		super(ctx, env);
		const database = durableObjectDatabase(ctx);
		this.store = new InboxStore(database);
		this.outbox = new DispatchOutbox(database);
	}

	private async scheduleAlarm(timestamp: number): Promise<void> {
		await scheduleAlarmUnlessAnEarlierAlarmIsPending(this.ctx, timestamp);
	}

	override async alarm(): Promise<void> {
		await dispatchNotification(
			this.outbox,
			(timestamp) => this.scheduleAlarm(timestamp),
			() => dispatchAdmission(this.env),
			Math.floor(Date.now() / 1000),
		);
	}

	override async fetch(request: Request): Promise<Response> {
		try {
			const url = new URL(request.url);
			const now = Math.floor(Date.now() / 1000);
			if (url.origin !== this.env.REGISTRY_ORIGIN || url.search !== '') {
				throw new HttpError(400, 'The request endpoint is invalid.');
			}
			if (request.method === 'GET' && url.pathname === '/health') {
				return json({ status: 'ok' });
			}
			const statusID = /^\/v1\/submissions\/([0-9a-f-]{36})$/u.exec(
				url.pathname,
			)?.[1];
			if (request.method === 'GET' && statusID) {
				return json(this.store.status(statusID));
			}
			if (request.method !== 'POST') {
				throw new HttpError(404, 'The requested endpoint does not exist.');
			}
			if (url.pathname === '/v1/submissions') {
				const parsed = submission(await body(request));
				const auth = await publisher(
					await verify(bearer(request), this.env.REGISTRY_ORIGIN),
					parsed,
				);
				const hash = await digest(JSON.stringify(parsed));
				return json(
					await submitWithWakeup(
						(timestamp) => this.scheduleAlarm(timestamp),
						now,
						() => this.store.submit(parsed, auth, hash, now),
					),
					202,
				);
			}
			const completionID = /^\/v1\/claims\/([0-9a-f-]{36})\/complete$/u.exec(
				url.pathname,
			)?.[1];
			const retryID = /^\/v1\/claims\/([0-9a-f-]{36})\/retry$/u.exec(url.pathname)?.[1];
			if (url.pathname === '/v1/claims' || completionID || retryID) {
				const identity = consumer(
					await verify(
						bearer(request),
						`${this.env.REGISTRY_ORIGIN}/validator`,
					),
					this.env,
				);
				if (retryID) {
					const input = object(await body(request));
					exactKeys(input, ['lease_id']);
					return json(
						await submitWithWakeup(
							(timestamp) => this.scheduleAlarm(timestamp),
							now,
							() => this.store.retry(retryID, identity, text(input.lease_id, 36), now),
						),
					);
				}
				if (!completionID) return json(this.store.claim(identity, now));
				const input = object(await body(request));
				exactKeys(input, ['lease_id', 'status', 'detail']);
				if (input.status !== 'published' && input.status !== 'rejected') {
					throw new HttpError(400, 'The completion status must be published or rejected.');
				}
				const detail = input.detail === undefined ? undefined : text(input.detail, 1024);
				return json(
					this.store.complete(
						completionID,
						identity,
						text(input.lease_id, 36),
						input.status,
						detail,
						now,
					),
				);
			}
			throw new HttpError(404, 'The requested endpoint does not exist.');
		} catch (error) {
			if (error instanceof HttpError) {
				return errorResponse(error);
			}
			return json({ error: 'The publication inbox is temporarily unavailable.' }, 503);
		}
	}
}

export class ActionBumpDeploymentReviewHolds extends DurableObject<Env> {
	private readonly pendingActionBumpDeploymentReviewHoldStore: PendingActionBumpDeploymentReviewHoldStore;
	constructor(ctx: DurableObjectState, env: Env) {
		super(ctx, env);
		this.pendingActionBumpDeploymentReviewHoldStore = new PendingActionBumpDeploymentReviewHoldStore(
			durableObjectDatabase(ctx),
		);
	}

	async holdPendingActionBumpDeploymentReview(hold: PendingActionBumpDeploymentReviewHold): Promise<void> {
		await scheduleAlarmUnlessAnEarlierAlarmIsPending(
			this.ctx,
			Date.now() + actionBumpDeploymentReviewRecheckIntervalSeconds * 1000,
		);
		this.pendingActionBumpDeploymentReviewHoldStore.holdUnlessAlreadyHeld(hold);
	}

	override async alarm(): Promise<void> {
		await recheckPendingActionBumpDeploymentReviewHolds({
			holdStore: this.pendingActionBumpDeploymentReviewHoldStore,
			embeddedActionMajorVersionOfDeployedWorker,
			nowEpochSeconds: Math.floor(Date.now() / 1000),
			scheduleNextRecheckAlarm: (timestamp) => scheduleAlarmUnlessAnEarlierAlarmIsPending(this.ctx, timestamp),
			submitActionBumpDeploymentReview: async (submission) => {
				await this.env.DEPLOYMENT_REVIEWS.send({
					kind: 'verdict',
					review: { ...submission, environmentName: actionBumpDeploymentEnvironment },
				});
			},
		});
	}
}

export default {
	async fetch(request: Request, env: Env): Promise<Response> {
		const rejected = preflight(request, env);
		if (rejected) return rejected;
		if (new URL(request.url).pathname === githubWebhookPath) {
			return handleGitHubWebhookDelivery(request, env, async review => {
				await env.DEPLOYMENT_REVIEWS.send({ kind: 'request', request: review });
			});
		}
		return env.INBOX.getByName('publication-inbox-v1').fetch(request);
	},
	async queue(batch: MessageBatch<DeploymentReviewMessage>, env: Env): Promise<void> {
		for (const message of batch.messages) {
			const job = message.body;
			try {
				if (job.kind === 'request') {
					const response = await processDeploymentReview(job.request, env, outbound => fetch(outbound), {
						embeddedActionMajorVersionOfDeployedWorker,
						holdPendingActionBumpDeploymentReview: hold =>
							env.ACTION_BUMP_DEPLOYMENT_REVIEW_HOLDS.getByName(actionBumpDeploymentReviewHoldsDurableObjectName)
								.holdPendingActionBumpDeploymentReview(hold),
					});
					if (!response.ok) {
						message.retry({ delaySeconds: Math.min(300, 5 * 2 ** (message.attempts - 1)) });
						continue;
					}
				} else {
					await submitDeploymentProtectionRuleReview(env, job.review);
				}
				message.ack();
			} catch (error) {
				console.error(JSON.stringify({
					event: 'deployment-review-queue-attempt-failed',
					run: job.kind === 'request' ? job.request.workflowRunID : job.review.workflowRunID,
					attempt: message.attempts,
					failure: error instanceof DeploymentProtectionRuleReviewFailure ? error.details : { code: 'unexpected' },
				}));
				message.retry({ delaySeconds: Math.min(300, 5 * 2 ** (message.attempts - 1)) });
			}
		}
	},
} satisfies ExportedHandler<Env, DeploymentReviewMessage>;
