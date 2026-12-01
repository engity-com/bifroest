import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { required } from './required.ts';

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
        await original.goto(`${base}/#Work`);
        await original.getByRole('dialog', { name: 'Sign in', exact: true }).waitFor();
        const completed = original.waitForResponse(
            async (response) =>
                new URL(response.url()).pathname === `${prefix}/api/v1/login/poll` &&
                response.status() === 200 &&
                ((await response.json()) as { status?: string }).status === 'authorized',
        );
        const popupEvent = original.waitForEvent('popup');
        await original.locator('form button[type="submit"]').click();
        const popup = await popupEvent;
        await popup.waitForEvent('close');
        assert.equal(original.isClosed(), false);
        const result = (await (await completed).json()) as {
            principal: string;
            rememberMe: string;
        };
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
