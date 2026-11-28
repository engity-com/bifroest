import assert from 'node:assert/strict';
import { test } from 'node:test';
import { captureBrowserInputs } from '../scripts/browser-release.ts';
import { singleBuildArguments, singleBuildEnvironment } from '../scripts/build-single.ts';
import { toolVersion } from '../scripts/tool-versions.ts';

test('build and test helpers run on the pinned Bun runtime, not Node', () => {
    assert.equal(process.versions.bun, toolVersion('bun'));
    assert(Reflect.has(globalThis, 'Bun'));
});

test('the helper uses the host environment, never the binary target or release secrets', () => {
    const input = {
        GOOS: 'windows',
        GOARCH: 'arm64',
        GOARM: '6',
        GOAMD64: 'v3',
        CGO_ENABLED: '1',
        GOFLAGS: '-mod=vendor',
        GOPROXY: 'off',
        GOTOOLCHAIN: 'local',
        PATH: '/nix/store/provided-tools/bin',
        GITHUB_TOKEN: 'not-for-building',
        GH_TOKEN: 'not-for-building',
        BIFROEST_DARWIN_CERTIFICATE: 'not-for-building',
        BIFROEST_DARWIN_RELEASE_REQUIRED: 'true',
    };
    const env = singleBuildEnvironment(input);
    for (const key of [
        'GOOS',
        'GOARCH',
        'GOARM',
        'GOAMD64',
        'GITHUB_TOKEN',
        'GH_TOKEN',
        'BIFROEST_DARWIN_CERTIFICATE',
        'BIFROEST_DARWIN_RELEASE_REQUIRED',
    ]) {
        assert.equal(env[key], undefined, key);
    }
    assert.equal(env.CGO_ENABLED, '0');
    assert.equal(env.GOFLAGS, '-mod=vendor');
    assert.equal(env.GOPROXY, 'off');
    assert.equal(env.GOTOOLCHAIN, 'local');
    assert.equal(env.GOENV, 'off');
    assert.equal(env.GOWORK, 'off');
    assert.equal(env.PATH, input.PATH);
    assert.equal(input.GOOS, 'windows', 'the caller environment is not mutated');
});

test('GOOS and GOARCH default independently, and arguments remain separate argv entries', () => {
    const prefix = ['run', './cmd/build', 'build-binary-single'];
    assert.deepEqual(singleBuildArguments({}, 'linux', 'amd64', []), [
        ...prefix,
        '--os=linux',
        '--arch=amd64',
        '--arm=',
    ]);
    assert.deepEqual(singleBuildArguments({ GOARCH: 'arm64' }, 'linux', 'amd64', []), [
        ...prefix,
        '--os=linux',
        '--arch=arm64',
        '--arm=',
    ]);
    assert.deepEqual(
        singleBuildArguments({ GOOS: 'windows' }, 'linux', 'amd64', [
            '--output=directory with spaces/bifroest.exe',
        ]),
        [
            ...prefix,
            '--os=windows',
            '--arch=amd64',
            '--arm=',
            '--output=directory with spaces/bifroest.exe',
        ],
    );
    assert.deepEqual(singleBuildArguments({ GOARCH: 'arm', GOARM: '6' }, 'linux', 'amd64', []), [
        ...prefix,
        '--os=linux',
        '--arch=arm',
        '--arm=6',
    ]);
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
