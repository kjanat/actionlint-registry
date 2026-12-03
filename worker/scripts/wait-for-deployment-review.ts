import { setTimeout } from 'node:timers/promises';

export async function waitForDeploymentReview(ready: () => boolean | Promise<boolean>): Promise<void> {
	const deadline = AbortSignal.timeout(15000);
	while (!await ready()) await setTimeout(50, undefined, { signal: deadline });
}
