import { fileURLToPath } from 'node:url';
import { buildCommand } from './build-command.ts';

// Upstream and distribution builds share the Go-owned WASM/license pipeline.
export function buildBrowserGo(output: URL, kind: 'key' | 'transfer' | 'evidence'): void {
    buildCommand<boolean>('browser-go', [`--output=${fileURLToPath(output)}`, `--kind=${kind}`]);
}

export function buildBrowserKey(output: URL): void {
    buildBrowserGo(output, 'key');
}
