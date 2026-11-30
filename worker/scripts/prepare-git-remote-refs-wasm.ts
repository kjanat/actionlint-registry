import { copyFile, mkdir } from 'node:fs/promises';
import { URL } from 'node:url';

const packageManifest = import.meta.resolve('git-remote-refs/package.json');
const source = new URL('./wasm/git_remote_refs_wasm_bg.wasm', packageManifest);
const destination = new URL('../.generated/git-remote-refs.wasm', import.meta.url);
await mkdir(new URL('.', destination), { recursive: true });
await copyFile(source, destination);
