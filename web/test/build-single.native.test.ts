import assert from 'node:assert/strict';
import { test } from 'node:test';
import { captureBrowserInputs } from '../scripts/browser-release.ts';
import { buildCommand } from '../scripts/build-command.ts';

test('build and test helpers run on the pinned Bun runtime, not Node', () => {
    assert.equal(process.versions.bun, buildCommand<string>('tool-versions', ['--name=bun']));
    assert(Reflect.has(globalThis, 'Bun'));
});

test('a supplied source revision cannot claim a clean release checkout', () => {
    const revision = 'a'.repeat(40);
    const inputs = captureBrowserInputs(undefined, revision);
    assert.equal(inputs.revision, revision);
    assert.equal(inputs.dirty, true);
    assert(inputs.inputs.some((input) => input.name === 'cmd/build/build-binary-single.go'));
    for (const invalid of ['', 'main', 'a'.repeat(39), 'A'.repeat(40)]) {
        assert.throws(() => captureBrowserInputs(undefined, invalid), /source revision/u);
    }
});
