import { buildBrowserGo } from './browser-key.ts';

export function buildBrowserEvidence(output: URL): void {
    buildBrowserGo(output, 'evidence');
}
