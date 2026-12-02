import type { Response } from 'playwright';
import { existingManagementWire } from './management-wire.ts';

export interface CaptureResponse {
    status: Response['status'];
    json: Response['json'];
    finished: Response['finished'];
    url: Response['url'];
    request: () => { method(): string };
}

interface ResponseObserverPage {
    waitForResponse(
        predicate: (response: CaptureResponse) => boolean,
        options?: { timeout: number },
    ): Promise<CaptureResponse>;
}

export interface CapturedResponse {
    error?: string;
    status?: number;
    body?: Awaited<ReturnType<Response['json']>>;
}

// Register before the triggering action and read as soon as headers arrive,
// not after unrelated UI awaits. Header/body/completion share Playwright's
// existing default 30-second budget; this observes, never retries a request.
export function captureJsonResponse(page: object, pathname: string): Promise<CapturedResponse> {
    let timer: ReturnType<typeof setTimeout>;
    const deadline = new Promise<CapturedResponse>((resolve) => {
        timer = setTimeout(() => resolve({ error: 'response-capture-timeout' }), 30_000);
    });
    const captured = (async () => {
        try {
            const wire = existingManagementWire(page);
            const response =
                wire === undefined
                    ? await (page as ResponseObserverPage).waitForResponse(
                          (response) =>
                              new URL(response.url()).pathname === pathname &&
                              response.request().method() === 'POST',
                          { timeout: 30_000 },
                      )
                    : await wire.waitForResponse(
                          (response) => new URL(response.url()).pathname === pathname,
                      );
            const [body, finished] = await Promise.allSettled([
                Promise.resolve().then(() => response.json()),
                Promise.resolve().then(() => response.finished()),
            ]);
            if (
                body.status !== 'fulfilled' ||
                finished.status !== 'fulfilled' ||
                finished.value !== null
            ) {
                return { error: 'response-capture-incomplete' };
            }
            return { status: response.status(), body: body.value };
        } catch {
            // Always settle to an explicit failure, even before the caller awaits.
            // Never retain a transport exception, cause or partial/private body.
            return { error: 'response-capture-failed' };
        }
    })();
    return Promise.race([captured, deadline]).finally(() => clearTimeout(timer));
}

export type AuthorizedLoginObservation =
    | { principal: string; rememberMe: string }
    | { error: 'capture-failed' | 'invalid-result' };

// Test-only init script: read before the app can navigate or retire this fetch.
// Keep Chrome's real transport and the original response; retain no bearer token.
export function installAuthorizedLoginObserver(pathname: string) {
    const state = globalThis as typeof globalThis & {
        testAuthorizedLogin: AuthorizedLoginObservation | undefined;
    };
    const endpoint = new URL(pathname, location.origin).href;
    const transport = globalThis.fetch.bind(globalThis);
    state.testAuthorizedLogin = undefined;
    globalThis.fetch = async (...args) => {
        const response = await transport(...args);
        if (
            args[1]?.method === 'POST' &&
            response.url === endpoint &&
            response.status === 200 &&
            state.testAuthorizedLogin === undefined
        ) {
            try {
                const body = await response.clone().json();
                if (body?.status === 'authorized' && state.testAuthorizedLogin === undefined) {
                    state.testAuthorizedLogin =
                        typeof body.principal === 'string' && typeof body.rememberMe === 'string'
                            ? { principal: body.principal, rememberMe: body.rememberMe }
                            : { error: 'invalid-result' };
                }
            } catch {
                state.testAuthorizedLogin ??= { error: 'capture-failed' };
            }
        }
        return response;
    };
}

// Test-only init script: install BEFORE BrowserClient binds its transport.
// Keep Chrome's actual fetch/DNS/TLS/Origin/abort policy, not a Node HTTP proxy.
// Do not close over module state: Playwright serializes this function.
export function installPreparationObserver() {
    const uuid = (value: unknown) => {
        if (typeof value !== 'string') {
            return false;
        }
        if (/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u.test(value)) {
            return !/^0{8}-(?:0{4}-){3}0{12}$/u.test(value);
        }
        if (value.length < 16 || value.length > 22) {
            return false;
        }
        const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
        let number = 0n;
        for (const char of value) {
            const digit = alphabet.indexOf(char);
            if (digit < 0) {
                return false;
            }
            number = number * 58n + BigInt(digit);
        }
        if (number === 0n) {
            return false;
        }
        let bytes = 0;
        while (number) {
            bytes++;
            number >>= 8n;
        }
        return bytes + (value.match(/^1*/u)?.[0].length ?? 0) === 16;
    };
    const endpoint = new URL('/api/v1/management/sessions/prepare', location.origin).href;
    const transport = globalThis.fetch.bind(globalThis);
    globalThis.testPreparationReceipt = undefined;
    globalThis.fetch = async (...args) => {
        const response = await transport(...args);
        if (
            response.url === endpoint &&
            response.status === 202 &&
            globalThis.testPreparationReceipt === undefined
        ) {
            // Reserve exactly the first receipt, even if a second request overlaps.
            globalThis.testPreparationReceipt = { status: 202, error: 'capture-pending' };
            try {
                const { target } = await response.clone().json();
                if (
                    target !== null &&
                    typeof target === 'object' &&
                    !Array.isArray(target) &&
                    Object.keys(target).sort().join(',') === 'flow,id' &&
                    typeof target.flow === 'string' &&
                    target.flow.length > 0 &&
                    target.flow.length <= 255 &&
                    target.flow.isWellFormed() &&
                    !/[\p{Cc}]/u.test(target.flow) &&
                    uuid(target.id)
                ) {
                    globalThis.testPreparationReceipt = {
                        status: 202,
                        target: { flow: target.flow, id: target.id },
                    };
                } else {
                    globalThis.testPreparationReceipt = { status: 202, error: 'invalid-target' };
                }
            } catch {
                // A capture failure remains an explicit failed test observation, never
                // a raw exception/cause/body or a fabricated successful preparation.
                globalThis.testPreparationReceipt = { status: 202, error: 'capture-failed' };
            }
        }
        return response; // Original response; no new request, retry or modified body.
    };
}

import assert from 'node:assert/strict';

export function assertCatalogRequestPrivacy(request: {
    url(): string;
    headers(): Record<string, string>;
}) {
    // Keep actual/expected and nested error causes boolean-only. A failed
    // privacy assertion must not become a second disclosure in CI diagnostics.
    assert.equal(new URL(request.url()).search === '', true);
    assert.equal(request.headers().cookie === undefined, true);
}
