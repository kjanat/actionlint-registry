#!/usr/bin/env bun

import manifest from './package.json' with { type: 'json' };
import { publicActionCLI } from './actions/src/public-action-cli.ts';

await publicActionCLI
	.manifest(manifest)
	.links({ version: `https://www.npmjs.com/package/${manifest.name}/v/${manifest.version}` })
	.help({ commandHeader: true })
	.run();
