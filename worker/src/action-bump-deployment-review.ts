import { DeploymentProtectionRuleReviewFailure } from '#github-app';
import type { ScheduleAlarm } from '#outbox';
import type { Database } from '#store';

export const actionBumpDeploymentReviewHoldDurationSeconds = 30 * 60;
export const actionBumpDeploymentReviewRecheckIntervalSeconds = 60;
export const actionBumpDeploymentReviewHoldsDurableObjectName = 'action-bump-deployment-review-holds-v1';

export interface PendingActionBumpDeploymentReviewHold {
	workflowRunID: string;
	requiredActionMajorVersionOfRun: number;
	holdDeadlineEpochSeconds: number;
}

export type ActionBumpDeploymentReviewDecision =
	| { kind: 'approve'; comment: string }
	| { kind: 'keep-holding' }
	| { kind: 'reject'; comment: string };

export interface ActionBumpDeploymentReviewDecisionInput {
	requiredActionMajorVersionOfRun: number;
	embeddedActionMajorVersionOfDeployedWorker: number;
	nowEpochSeconds: number;
	holdDeadlineEpochSeconds: number;
}

export function decideActionBumpDeploymentReviewForDeployedWorker(
	input: ActionBumpDeploymentReviewDecisionInput,
): ActionBumpDeploymentReviewDecision {
	if (input.embeddedActionMajorVersionOfDeployedWorker >= input.requiredActionMajorVersionOfRun) {
		return {
			kind: 'approve',
			comment: `The registry bot approved action major version ${input.requiredActionMajorVersionOfRun}. `
				+ `The deployed registry worker serves action major version ${input.embeddedActionMajorVersionOfDeployedWorker}.`,
		};
	}
	if (input.nowEpochSeconds < input.holdDeadlineEpochSeconds) return { kind: 'keep-holding' };
	return {
		kind: 'reject',
		comment:
			`The deployed registry worker serves action major version ${input.embeddedActionMajorVersionOfDeployedWorker}. `
			+ `This run needs action major version ${input.requiredActionMajorVersionOfRun}. `
			+ `No registry worker with that version deployed within ${
				actionBumpDeploymentReviewHoldDurationSeconds / 60
			} minutes.`,
	};
}

const pendingActionBumpDeploymentReviewHoldsSchema = `
CREATE TABLE IF NOT EXISTS pending_action_bump_deployment_review_holds (
 workflow_run_id TEXT PRIMARY KEY,
 required_action_major_version_of_run INTEGER NOT NULL,
 hold_deadline_epoch_seconds INTEGER NOT NULL
);`;

function storedPositiveSafeInteger(value: unknown): number {
	if (typeof value !== 'number' || !Number.isSafeInteger(value) || value <= 0) {
		throw new Error('The pending action-bump deployment review holds contain an invalid integer.');
	}
	return value;
}

function storedWorkflowRunID(value: unknown): string {
	if (typeof value !== 'string' || !/^[1-9][0-9]{0,19}$/u.test(value)) {
		throw new Error('The pending action-bump deployment review holds contain an invalid workflow run ID.');
	}
	return value;
}

export class PendingActionBumpDeploymentReviewHoldStore {
	constructor(private readonly database: Database) {
		database.query(pendingActionBumpDeploymentReviewHoldsSchema);
	}

	holdUnlessAlreadyHeld(hold: PendingActionBumpDeploymentReviewHold): void {
		this.database.query(
			'INSERT INTO pending_action_bump_deployment_review_holds(workflow_run_id,required_action_major_version_of_run,hold_deadline_epoch_seconds) VALUES(?,?,?) ON CONFLICT(workflow_run_id) DO NOTHING',
			hold.workflowRunID,
			hold.requiredActionMajorVersionOfRun,
			hold.holdDeadlineEpochSeconds,
		);
	}

	listPendingHolds(): PendingActionBumpDeploymentReviewHold[] {
		return this.database.query(
			'SELECT workflow_run_id,required_action_major_version_of_run,hold_deadline_epoch_seconds FROM pending_action_bump_deployment_review_holds ORDER BY hold_deadline_epoch_seconds,workflow_run_id',
		).map(row => {
			if (row === null || typeof row !== 'object') {
				throw new Error('The pending action-bump deployment review holds contain an invalid row.');
			}
			const columns = Object.fromEntries(Object.entries(row));
			return {
				workflowRunID: storedWorkflowRunID(columns.workflow_run_id),
				requiredActionMajorVersionOfRun: storedPositiveSafeInteger(columns.required_action_major_version_of_run),
				holdDeadlineEpochSeconds: storedPositiveSafeInteger(columns.hold_deadline_epoch_seconds),
			};
		});
	}

	releaseHold(workflowRunID: string): void {
		this.database.query(
			'DELETE FROM pending_action_bump_deployment_review_holds WHERE workflow_run_id=?',
			workflowRunID,
		);
	}
}

export interface ActionBumpDeploymentReviewSubmission {
	workflowRunID: string;
	state: 'approved' | 'rejected';
	comment: string;
}

export interface PendingActionBumpDeploymentReviewRecheck {
	holdStore: PendingActionBumpDeploymentReviewHoldStore;
	embeddedActionMajorVersionOfDeployedWorker: number;
	nowEpochSeconds: number;
	scheduleNextRecheckAlarm: ScheduleAlarm;
	submitActionBumpDeploymentReview(submission: ActionBumpDeploymentReviewSubmission): Promise<void>;
}

export async function recheckPendingActionBumpDeploymentReviewHolds(
	recheck: PendingActionBumpDeploymentReviewRecheck,
): Promise<void> {
	const pendingHolds = recheck.holdStore.listPendingHolds();
	if (pendingHolds.length === 0) return;
	await recheck.scheduleNextRecheckAlarm(
		(recheck.nowEpochSeconds + actionBumpDeploymentReviewRecheckIntervalSeconds) * 1000,
	);
	for (const hold of pendingHolds) {
		const decision = decideActionBumpDeploymentReviewForDeployedWorker({
			requiredActionMajorVersionOfRun: hold.requiredActionMajorVersionOfRun,
			embeddedActionMajorVersionOfDeployedWorker: recheck.embeddedActionMajorVersionOfDeployedWorker,
			nowEpochSeconds: recheck.nowEpochSeconds,
			holdDeadlineEpochSeconds: hold.holdDeadlineEpochSeconds,
		});
		if (decision.kind === 'keep-holding') continue;
		const state = decision.kind === 'approve' ? 'approved' : 'rejected';
		try {
			await recheck.submitActionBumpDeploymentReview({
				workflowRunID: hold.workflowRunID,
				state,
				comment: decision.comment,
			});
		} catch (error) {
			const failure = error instanceof DeploymentProtectionRuleReviewFailure ? error.details : { code: 'unexpected' };
			const deadlinePassed = recheck.nowEpochSeconds >= hold.holdDeadlineEpochSeconds;
			console.error(JSON.stringify({
				event: deadlinePassed ? 'action-bump-deployment-review-dropped' : 'action-bump-deployment-review-retrying',
				run: hold.workflowRunID,
				state,
				failure,
			}));
			if (deadlinePassed) recheck.holdStore.releaseHold(hold.workflowRunID);
			continue;
		}
		recheck.holdStore.releaseHold(hold.workflowRunID);
		console.info(JSON.stringify({
			event: 'action-bump-deployment-review-succeeded',
			run: hold.workflowRunID,
			state,
		}));
	}
}
