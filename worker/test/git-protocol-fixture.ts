export function packet(line: string): string {
	return (new TextEncoder().encode(line).length + 4).toString(16).padStart(4, '0') + line;
}

export const gitDiscovery = packet('# service=git-upload-pack\n') + '0000'
	+ packet('version 2\n') + packet('ls-refs=unborn\n') + '0000';

export function gitHead(target = 'refs/heads/release/current'): string {
	return `${packet(`${'a'.repeat(40)} HEAD${target ? ` symref-target:${target}` : ''}\n`)}0000`;
}
