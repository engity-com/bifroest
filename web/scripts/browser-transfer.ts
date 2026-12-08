import { buildBrowserGo } from './browser-key.ts';

export function buildBrowserTransfer(output: URL): void {
    buildBrowserGo(output, 'transfer');
}
