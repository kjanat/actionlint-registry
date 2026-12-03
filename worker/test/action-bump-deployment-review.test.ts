import { Database } from 'bun:sqlite';
import { afterEach, beforeEach, describe, expect, mock, spyOn, test } from 'bun:test';
import type {
	ActionBumpDeploymentReviewSubmission,
	PendingActionBumpDeploymentReviewHold,
} from '#action-bump-deployment-review';
import {
	decideActionBumpDeploymentReviewForDeployedWorker,
	PendingActionBumpDeploymentReviewHoldStore,
	recheckPendingActionBumpDeploymentReviewHolds,
} from '#action-bump-deployment-review';
import { DeploymentProtectionRuleReviewFailure } from '#github-app';
import type { Database as StoreDatabase } from '#store';

const openDatabases: Database[] = [];
let logs: string[] = [];

function recordLog(...values: unknown[]): void {
	logs.push(values.map(String).join(' '));
}

beforeEach(() => {
	logs = [];
	spyOn(console, 'info').mockImplementation(recordLog);
	spyOn(console, 'error').mockImplementation(recordLog);
});

afterEach(() => {
	mock.restore();
	for (const database of openDatabases.splice(0)) database.close();
});

function pendingActionBumpDeploymentReviewHoldStore(): PendingActionBumpDeploymentReviewHoldStore {
	const database = new Database(':memory:');
	openDatabases.push(database);
	const adapter: StoreDatabase = {
		query(sql, ...bindings) {
			if (sql.includes('CREATE TABLE')) {
				database.run(sql);
				return [];
			}
			return database.query(sql).all(...bindings);
		},
		transaction: (run) => database.transaction(run)(),
	};
	return new PendingActionBumpDeploymentReviewHoldStore(adapter);
}

function hold(overrides: Partial<PendingActionBumpDeploymentReviewHold> = {}): PendingActionBumpDeploymentReviewHold {
	return { workflowRunID: '5678', requiredActionMajorVersionOfRun: 2, holdDeadlineEpochSeconds: 2800, ...overrides };
}

describe('Action-bump deployment review decision', () => {
	test('It approves when the deployed worker serves the required action major version or a newer one.', () => {
		for (const embeddedActionMajorVersionOfDeployedWorker of [2, 3]) {
			expect(decideActionBumpDeploymentReviewForDeployedWorker({
				requiredActionMajorVersionOfRun: 2,
				embeddedActionMajorVersionOfDeployedWorker,
				nowEpochSeconds: 5000,
				holdDeadlineEpochSeconds: 2800,
			})).toEqual({
				kind: 'approve',
				comment: 'The registry bot approved action major version 2. '
					+ `The deployed registry worker serves action major version ${embeddedActionMajorVersionOfDeployedWorker}.`,
			});
		}
	});

	test('It keeps holding an older deployed worker before the deadline.', () => {
		expect(decideActionBumpDeploymentReviewForDeployedWorker({
			requiredActionMajorVersionOfRun: 2,
			embeddedActionMajorVersionOfDeployedWorker: 1,
			nowEpochSeconds: 2799,
			holdDeadlineEpochSeconds: 2800,
		})).toEqual({ kind: 'keep-holding' });
	});

	test('It rejects an older deployed worker at and after the deadline.', () => {
		for (const nowEpochSeconds of [2800, 9000]) {
			expect(decideActionBumpDeploymentReviewForDeployedWorker({
				requiredActionMajorVersionOfRun: 2,
				embeddedActionMajorVersionOfDeployedWorker: 1,
				nowEpochSeconds,
				holdDeadlineEpochSeconds: 2800,
			})).toEqual({
				kind: 'reject',
				comment: 'The deployed registry worker serves action major version 1. '
					+ 'This run needs action major version 2. '
					+ 'No registry worker with that version deployed within 30 minutes.',
			});
		}
	});
});

describe('Pending action-bump deployment review hold store', () => {
	test('It stores one hold per workflow run and keeps the first deadline.', () => {
		const holdStore = pendingActionBumpDeploymentReviewHoldStore();
		holdStore.holdUnlessAlreadyHeld(hold());
		holdStore.holdUnlessAlreadyHeld(hold({ requiredActionMajorVersionOfRun: 3, holdDeadlineEpochSeconds: 9999 }));
		holdStore.holdUnlessAlreadyHeld(hold({ workflowRunID: '9012', holdDeadlineEpochSeconds: 2700 }));
		expect(holdStore.listPendingHolds()).toEqual([
			hold({ workflowRunID: '9012', holdDeadlineEpochSeconds: 2700 }),
			hold(),
		]);
		holdStore.releaseHold('5678');
		expect(holdStore.listPendingHolds()).toEqual([hold({ workflowRunID: '9012', holdDeadlineEpochSeconds: 2700 })]);
	});
});

describe('Pending action-bump deployment review recheck', () => {
	function recheckHarness(submitFailure?: Error) {
		const holdStore = pendingActionBumpDeploymentReviewHoldStore();
		const submissions: ActionBumpDeploymentReviewSubmission[] = [];
		const scheduledAlarms: number[] = [];
		return {
			holdStore,
			submissions,
			scheduledAlarms,
			recheck: (embeddedActionMajorVersionOfDeployedWorker: number, nowEpochSeconds: number) =>
				recheckPendingActionBumpDeploymentReviewHolds({
					holdStore,
					embeddedActionMajorVersionOfDeployedWorker,
					nowEpochSeconds,
					scheduleNextRecheckAlarm: async timestamp => {
						scheduledAlarms.push(timestamp);
					},
					submitActionBumpDeploymentReview: async submission => {
						submissions.push(submission);
						if (submitFailure !== undefined) throw submitFailure;
					},
				}),
		};
	}

	test('It schedules no alarm and submits nothing without pending holds.', async () => {
		const { submissions, scheduledAlarms, recheck } = recheckHarness();
		await recheck(1, 1000);
		expect(submissions).toEqual([]);
		expect(scheduledAlarms).toEqual([]);
	});

	test('It keeps holding while the deployed worker is older, then approves after a newer worker deploys.', async () => {
		const { holdStore, submissions, scheduledAlarms, recheck } = recheckHarness();
		holdStore.holdUnlessAlreadyHeld(hold());
		await recheck(1, 1060);
		expect(submissions).toEqual([]);
		expect(scheduledAlarms).toEqual([1120000]);
		expect(holdStore.listPendingHolds()).toEqual([hold()]);
		await recheck(2, 1120);
		expect(submissions).toEqual([{
			workflowRunID: '5678',
			state: 'approved',
			comment: 'The registry bot approved action major version 2. '
				+ 'The deployed registry worker serves action major version 2.',
		}]);
		expect(holdStore.listPendingHolds()).toEqual([]);
		expect(logs).toEqual([
			JSON.stringify({ event: 'action-bump-deployment-review-enqueued', run: '5678', state: 'approved' }),
		]);
	});

	test('It rejects and releases a hold once the deadline passes with an older deployed worker.', async () => {
		const { holdStore, submissions, recheck } = recheckHarness();
		holdStore.holdUnlessAlreadyHeld(hold());
		await recheck(1, 2800);
		expect(submissions).toEqual([{
			workflowRunID: '5678',
			state: 'rejected',
			comment: 'The deployed registry worker serves action major version 1. '
				+ 'This run needs action major version 2. '
				+ 'No registry worker with that version deployed within 30 minutes.',
		}]);
		expect(holdStore.listPendingHolds()).toEqual([]);
	});

	test('It keeps a hold for the next recheck when the review submission fails before the deadline.', async () => {
		const failure = new DeploymentProtectionRuleReviewFailure({
			code: 'http-error',
			stage: 'deployment-protection-rule-review',
			status: 502,
		});
		const { holdStore, scheduledAlarms, recheck } = recheckHarness(failure);
		holdStore.holdUnlessAlreadyHeld(hold());
		await recheck(2, 1500);
		expect(holdStore.listPendingHolds()).toEqual([hold()]);
		expect(scheduledAlarms).toEqual([1560000]);
		expect(logs).toEqual([
			JSON.stringify({
				event: 'action-bump-deployment-review-retrying',
				run: '5678',
				state: 'approved',
				failure: { code: 'http-error', stage: 'deployment-protection-rule-review', status: 502 },
			}),
		]);
	});

	test('It keeps the expired hold and schedules another alarm when the verdict enqueue fails.', async () => {
		const { holdStore, recheck, scheduledAlarms } = recheckHarness(new Error('secret upstream text'));
		holdStore.holdUnlessAlreadyHeld(hold());
		await recheck(1, 2900);
		expect(holdStore.listPendingHolds()).toEqual([hold()]);
		expect(scheduledAlarms).toEqual([2960000]);
		expect(logs).toEqual([
			JSON.stringify({
				event: 'action-bump-deployment-review-retrying',
				run: '5678',
				state: 'rejected',
				failure: { code: 'unexpected' },
			}),
		]);
	});

	test('It reviews every due hold in one recheck and keeps the others.', async () => {
		const { holdStore, submissions, recheck } = recheckHarness();
		holdStore.holdUnlessAlreadyHeld(hold({ workflowRunID: '1', requiredActionMajorVersionOfRun: 1 }));
		holdStore.holdUnlessAlreadyHeld(hold({ workflowRunID: '2', requiredActionMajorVersionOfRun: 3 }));
		holdStore.holdUnlessAlreadyHeld(hold({ workflowRunID: '3', holdDeadlineEpochSeconds: 1000 }));
		await recheck(2, 1500);
		expect(submissions.map(submission => [submission.workflowRunID, submission.state])).toEqual([
			['3', 'approved'],
			['1', 'approved'],
		]);
		expect(holdStore.listPendingHolds()).toEqual([hold({ workflowRunID: '2', requiredActionMajorVersionOfRun: 3 })]);
	});
});
