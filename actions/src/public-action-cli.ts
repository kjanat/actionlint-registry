// Compatibility entry point for callers using the original repository path.
import { runPublicCLI } from '@/cli.ts';
export { publicActionCLI } from '@/cli.ts';

if (import.meta.main) await runPublicCLI();
