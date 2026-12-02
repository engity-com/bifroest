import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { required } from './required.ts';
import {
    type AuthorizedLoginObservation,
    installAuthorizedLoginObserver,
} from './response-capture.ts';

const origin = required(process.argv[2]);
assert.match(origin, /^https:\/\/app\.example\.org:[0-9]+$/u);
const prefix = process.env.BIFROEST_TEST_HTTP_PREFIX ?? '';
const base = origin + prefix;
const browser = await chromium.launch({
    headless: true,
    args: ['--host-resolver-rules=MAP app.example.org 127.0.0.1', '--no-proxy-server'],
});
try {
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    context.setDefaultTimeout(15_000);
    const original = await context.newPage();
    if (process.argv[3] === 'ssh-login-only') {
        await original.goto(required(process.argv[4]));
        await original.getByRole('heading', { name: 'Confirm your SSH login' }).waitFor();
        await original
            .getByRole('button', { name: `Code ${required(process.argv[5])}`, exact: true })
            .click();
        await original.getByRole('heading', { name: 'Login successful' }).waitFor();
    } else {
        await original.addInitScript(installAuthorizedLoginObserver, `${prefix}/api/v1/login/poll`);
        await original.goto(`${base}/#Work`);
        await original.getByRole('dialog', { name: 'Sign in', exact: true }).waitFor();
        const popupEvent = original.waitForEvent('popup');
        await original.locator('form button[type="submit"]').click();
        const popup = await popupEvent;
        await popup.waitForEvent('close');
        assert.equal(original.isClosed(), false);
        await original.waitForFunction(
            () =>
                (globalThis as { testAuthorizedLogin?: AuthorizedLoginObservation })
                    .testAuthorizedLogin !== undefined,
        );
        const result = await original.evaluate(
            () =>
                (globalThis as { testAuthorizedLogin?: AuthorizedLoginObservation })
                    .testAuthorizedLogin,
        );
        assert(result && !('error' in result), 'the actual login result must be captured');
        assert.equal(result.principal, 'alice@example.org');
        assert.equal(result.rememberMe, 'forbidden');
    }
    const cookies = (await context.cookies(origin)).filter((cookie) =>
        cookie.name.startsWith('__Host-bifroest-'),
    );
    assert(cookies.length > 0);
    assert(
        cookies.every((cookie) => cookie.sameSite === 'Lax' && cookie.secure && cookie.httpOnly),
    );
    process.stdout.write(
        'PASS: real cross-site SAML POST, Lax return binding and final approval\n',
    );
} finally {
    await browser.close();
}
