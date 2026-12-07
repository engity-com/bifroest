import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { captureBrowserInputs } from '../scripts/browser-release.ts';
import { buildCommand, type SourceInfo } from '../scripts/build-command.ts';

test('build and test helpers run on the pinned Bun runtime, not Node', () => {
    assert.equal(process.versions.bun, buildCommand<string>('tool-versions', ['--name=bun']));
    assert(Reflect.has(globalThis, 'Bun'));
});

test('a supplied source revision cannot forge clean inputs or override bundle metadata', () => {
    const root = fileURLToPath(new URL('../../', import.meta.url));
    const revision = 'a'.repeat(40);
    const metadata = buildCommand<SourceInfo>('source-info', [], root);
    let inputs: ReturnType<typeof captureBrowserInputs>;
    if (metadata.kind === 'bundle') {
        inputs = captureBrowserInputs(root, metadata.revision);
        assert.equal(inputs.revision, metadata.revision);
        assert.equal(inputs.dirty, metadata.dirty);
        const foreignRevision = metadata.revision === revision ? 'b'.repeat(40) : revision;
        assert.throws(
            () => captureBrowserInputs(root, foreignRevision),
            /mismatched source bundle metadata/u,
        );
    } else {
        inputs = captureBrowserInputs(root, revision);
        assert.equal(inputs.revision, revision);
        assert.equal(inputs.dirty, true);
    }
    assert(inputs.inputs.some((input) => input.name === 'cmd/build/build-binary-single.go'));
    for (const invalid of ['', 'main', 'a'.repeat(39), 'A'.repeat(40)]) {
        assert.throws(() => captureBrowserInputs(undefined, invalid), /source revision/u);
    }
});
