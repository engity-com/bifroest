import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
    existsSync,
    lstatSync,
    readdirSync,
    readFileSync,
    realpathSync,
    writeFileSync,
} from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { buildCommand } from './build-command.ts';
import type { FrontendComponent, FrontendComponents } from './frontend-notices.ts';

interface RuntimeComponents {
    schema: string;
    toolchain: string;
    runtimeSHA256: string;
    runtimeSource: string;
    wasmSHA256: string;
}

export interface KeyComponents extends RuntimeComponents {
    modules: string[];
    moduleLicenses: Record<string, string>;
}

export interface WasmComponents extends RuntimeComponents {
    modules: { module: string; license: string }[];
    compression?: string;
    rawBytes?: number;
    compressedBytes?: number;
    compressedSHA256?: string;
}

export interface BrowserComponent extends FrontendComponent {
    ecosystem: string;
    artifacts: string[];
}

export interface BrowserManifest extends BrowserInputs {
    assets: { name: string; bytes: number; sha256: string }[];
    components: BrowserComponent[];
    scope: string;
}

export interface BrowserInputs {
    readonly revision: string;
    readonly dirty: boolean;
    readonly bun: string;
    readonly inputs: readonly {
        readonly name: string;
        readonly bytes: number;
        readonly sha256: string;
    }[];
}

const sha256 = (data: string | Uint8Array): string =>
    createHash('sha256').update(data).digest('hex');
const manifestName = 'browser-build.json';

function files(root: string, directory = root): string[] {
    const result: string[] = [];
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
        const path = join(directory, entry.name);
        const info = lstatSync(path);
        if (info.isSymbolicLink()) {
            throw new Error('Browser build inputs cannot contain symlinks');
        }
        if (info.isDirectory()) {
            result.push(...files(root, path));
        } else if (info.isFile() && info.nlink === 1) {
            result.push(relative(root, path).replaceAll('\\', '/'));
        } else {
            throw new Error('Browser build inputs must be regular single-link files');
        }
    }
    return result.sort();
}

function fingerprint(root: string, name: string) {
    const bytes = readFileSync(join(root, name));
    return { name, bytes: bytes.length, sha256: sha256(bytes) };
}

function coordinates(module: string) {
    const at = module.lastIndexOf('@');
    if (at < 1) {
        throw new Error('Browser Go module lacks exact version');
    }
    return { name: module.slice(0, at), version: module.slice(at + 1) };
}

// Bound only reviewed build outputs and conservative component inventories.
// This manifest is build metadata, not a signed/source-equivalence attestation.
export function writeBrowserRelease(
    output: URL,
    root = fileURLToPath(new URL('../../', import.meta.url)),
    snapshot?: BrowserInputs,
    sourceRevision?: string,
): void {
    const target = fileURLToPath(output);
    const tools = buildCommand<Record<string, string>>('tool-versions', [], root);
    const assets = files(target)
        .filter((name) => name !== manifestName)
        .map((name) => fingerprint(target, name));
    if (
        assets.length > 2048 ||
        assets.some((asset) => asset.bytes > 8 << 20) ||
        assets.reduce((total, asset) => total + asset.bytes, 0) > 64 << 20
    ) {
        throw new Error('Browser release inventory exceeds its fixed resource bounds');
    }
    for (const name of [
        'index.html',
        'login.html',
        'go-wasm-exec.js',
        'browser-key-worker.js',
        'browser-transfer-worker.js',
        'browser-evidence-worker.js',
        'third-party-licenses.txt',
        'frontend-components.json',
        'browser-key-components.json',
        'browser-transfer-components.json',
        'browser-evidence-components.json',
    ]) {
        if (!assets.some((asset) => asset.name === name)) {
            throw new Error('Browser release output is incomplete');
        }
    }
    const favicon = assets.find((asset) => /^favicon-[A-Za-z0-9_-]+\.svg$/u.test(asset.name));
    if (
        favicon === undefined ||
        ![`href="/assets/${favicon.name}"`, `href="./${favicon.name}"`].some((reference) =>
            readFileSync(join(target, 'index.html'), 'utf8').includes(reference),
        )
    ) {
        throw new Error(
            'Browser release favicon is missing or not referenced by its local asset URL',
        );
    }
    const json = <T>(name: string): T => JSON.parse(readFileSync(join(target, name), 'utf8')) as T;
    const frontend = json<FrontendComponents>('frontend-components.json');
    const key = json<KeyComponents>('browser-key-components.json');
    const transfer = json<WasmComponents>('browser-transfer-components.json');
    const evidence = json<WasmComponents>('browser-evidence-components.json');
    if (
        frontend.schema !== 'bifroest-frontend-components-v1' ||
        key.schema !== 'bifroest-browser-key-components-v1' ||
        transfer.schema !== 'bifroest-browser-transfer-components-v1' ||
        evidence.schema !== 'bifroest-browser-evidence-components-v1'
    ) {
        throw new Error('Browser component schema changed');
    }
    const runtime = sha256(readFileSync(join(target, 'go-wasm-exec.js')));
    for (const component of [key, transfer, evidence]) {
        if (
            component.toolchain !== `go${tools.go}` ||
            component.runtimeSHA256 !== runtime ||
            component.runtimeSource !== 'MISE-selected GOROOT/lib/wasm/wasm_exec.js'
        ) {
            throw new Error('Release browser assets require the pinned normal GOROOT runtime');
        }
    }
    if (
        sha256(readFileSync(join(target, 'browser-key.wasm'))) !== key.wasmSHA256 ||
        sha256(readFileSync(join(target, 'browser-transfer.wasm'))) !== transfer.wasmSHA256
    ) {
        throw new Error('Browser WASM inventory digest mismatch');
    }
    const compressed = readFileSync(join(target, 'browser-evidence.wasm.gz'));
    const raw = gunzipSync(compressed, { maxOutputLength: 24 << 20 });
    if (
        evidence.compression !== 'gzip' ||
        compressed.length !== evidence.compressedBytes ||
        raw.length !== evidence.rawBytes ||
        sha256(compressed) !== evidence.compressedSHA256 ||
        sha256(raw) !== evidence.wasmSHA256
    ) {
        throw new Error('Compressed browser WASM inventory mismatch');
    }
    const components: BrowserComponent[] = frontend.components.map((component) => ({
        ecosystem: 'npm',
        name: component.name,
        version: component.version,
        license: component.license,
        integrity: component.integrity,
        licenseTextSource: component.licenseTextSource,
        artifacts: ['browser-ui'],
    }));
    for (const asset of frontend.vendoredAssets ?? []) {
        if (
            asset.license !== 'Apache-2.0' ||
            typeof asset.integrity !== 'string' ||
            !/^sha256-[A-Za-z0-9+/]{43}=$/u.test(asset.integrity) ||
            !/^[0-9a-f]{64}$/u.test(asset.upstreamPathSHA256)
        ) {
            throw new Error('Invalid vendored browser asset provenance');
        }
        components.push({ ecosystem: 'vendored-svg', ...asset, artifacts: ['browser-ui'] });
    }
    const modules = new Map<string, BrowserComponent>();
    function add(module: string, license: string, artifact: string): void {
        const value = modules.get(module);
        if (value !== undefined) {
            if (value.license !== license) {
                throw new Error('Browser Go license inventories disagree');
            }
            if (!value.artifacts.includes(artifact)) {
                value.artifacts.push(artifact);
            }
        } else {
            modules.set(module, {
                ecosystem: 'golang',
                ...coordinates(module),
                license,
                integrity: '',
                licenseTextSource: 'go-licenses report/save with the shared release license policy',
                artifacts: [artifact],
            });
        }
    }
    for (const module of key.modules) {
        const license = key.moduleLicenses?.[module];
        if (typeof license !== 'string') {
            throw new Error('Missing browser key module license');
        }
        add(module, license, 'browser-key.wasm');
    }
    for (const module of transfer.modules) {
        add(module.module, module.license, 'browser-transfer.wasm');
    }
    for (const module of evidence.modules) {
        add(module.module, module.license, 'browser-evidence.wasm.gz');
    }
    components.push(...modules.values());
    components.push({
        ecosystem: 'go-runtime',
        name: 'Go runtime and standard library',
        version: tools.go ?? '',
        license: 'BSD-3-Clause',
        integrity: '',
        licenseTextSource: 'reviewed Go 1.27.4 BSD notice',
        artifacts: [
            'go-wasm-exec.js',
            'browser-key.wasm',
            'browser-transfer.wasm',
            'browser-evidence.wasm.gz',
        ],
    });
    for (const component of components) {
        component.artifacts.sort();
    }
    components.sort((left, right) =>
        `${left.ecosystem}/${left.name}@${left.version}`.localeCompare(
            `${right.ecosystem}/${right.name}@${right.version}`,
            'en-US',
        ),
    );
    const source = captureBrowserInputs(root, sourceRevision);
    if (snapshot !== undefined && JSON.stringify(source) !== JSON.stringify(snapshot)) {
        throw new Error('Browser inputs changed during frontend compilation');
    }
    const manifest = {
        schema: 'bifroest-browser-build-v2',
        scope: 'built-assets-and-conservative-components-not-source-attestation',
        ...source,
        go: key.toolchain,
        assets,
        components,
        localBundlingPatches: frontend.localBundlingPatches,
    };
    const bytes = `${JSON.stringify(manifest, null, 2)}\n`;
    if (Buffer.byteLength(bytes) > 512 << 10) {
        throw new Error('Browser release manifest exceeds metadata bound');
    }
    writeFileSync(join(target, manifestName), bytes);
}

export function captureBrowserInputs(
    root = fileURLToPath(new URL('../../', import.meta.url)),
    sourceRevision?: string,
): BrowserInputs {
    if (sourceRevision !== undefined && !/^[0-9a-f]{40}$/u.test(sourceRevision)) {
        throw new Error('Single build source revision must be 40 lowercase hex digits');
    }
    // Go reports canonical source paths even when the checkout was entered via
    // a directory symlink (e.g. mounted development drives).
    root = realpathSync(root);
    const inputNames = [
        '.gitattributes',
        'go.mod',
        'go.sum',
        'internal/build/licensing/browser.go',
        'internal/build/licensing/notices.go',
        'internal/toolcatalog/catalog.go',
        'cmd/build/build-binary-single.go',
        'cmd/build-single/main.go',
        'internal/build/single/build.go',
        'cmd/build/main.go',
        'cmd/build/build-third-party-notices.go',
        'cmd/build/build-tool.go',
        'internal/build/licensing/third-party-license-policy.json',
        'cmd/build/third-party-notices.tpl',
        'cmd/build/third-party-licenses/BSD-3-Clause-Go-1.27.4.txt',
        'web/package.json',
        'web/bun.lock',
        'web/bunfig.toml',
        'web/index.html',
        'web/login.html',
        'docs/assets/favicon.svg',
        'web/vite.app.config.ts',
        'mise.toml',
        'mise.tools.yaml',
    ];
    for (const directory of ['web/src', 'web/scripts', 'web/licenses']) {
        inputNames.push(...files(join(root, directory)).map((name) => `${directory}/${name}`));
    }
    const projectFiles = execFileSync(
        'go',
        [
            'list',
            '-deps',
            '-f',
            '{{if and .Module (eq .Module.Path "github.com/engity-com/bifroest")}}{{$dir := .Dir}}{{range .GoFiles}}{{$dir}}/{{.}}\n{{end}}{{range .EmbedFiles}}{{$dir}}/{{.}}\n{{end}}{{end}}',
            './cmd/browser-key',
            './cmd/browser-transfer',
            './cmd/browser-evidence',
        ],
        {
            cwd: root,
            env: { ...process.env, GOOS: 'js', GOARCH: 'wasm', CGO_ENABLED: '0' },
            encoding: 'utf8',
            maxBuffer: 8 << 20,
        },
    );
    for (const name of projectFiles.split('\n').filter(Boolean)) {
        const path = relative(root, realpathSync(name)).replaceAll('\\', '/');
        if (path.startsWith('../') || path.startsWith('/')) {
            throw new Error('Browser project source escapes repository');
        }
        inputNames.push(path);
    }
    const inputs = [...new Set(inputNames)].sort().map((name) => fingerprint(root, name));
    const snapshotPath = join(root, 'source-bundle.json');
    const snapshot = existsSync(snapshotPath)
        ? JSON.parse(readFileSync(snapshotPath, 'utf8'))
        : undefined;
    if (snapshot !== undefined) {
        if (
            snapshot.schemaVersion !== 1 ||
            !/^[0-9a-f]{40}$/u.test(snapshot.revision) ||
            typeof snapshot.dirty !== 'boolean' ||
            (sourceRevision !== undefined && sourceRevision !== snapshot.revision)
        ) {
            throw new Error('Invalid or mismatched source bundle metadata');
        }
        for (const input of inputs) {
            const expected = snapshot.files.find(
                (file: { name: string }) => file.name === input.name,
            );
            if (
                expected === undefined ||
                expected.sha256 !== input.sha256 ||
                expected.size !== input.bytes
            ) {
                throw new Error(`Browser input differs from source bundle: ${input.name}`);
            }
        }
    }
    const revision =
        snapshot?.revision ??
        sourceRevision ??
        execFileSync('git', ['rev-parse', 'HEAD'], {
            cwd: root,
            encoding: 'utf8',
        }).trim();
    // A packager-supplied revision is metadata, not evidence of a clean Git
    // checkout. Keep release CI's existing clean-input requirement intact.
    const dirty =
        snapshot?.dirty ??
        (sourceRevision !== undefined ||
            execFileSync(
                'git',
                [
                    'status',
                    '--porcelain',
                    '--untracked-files=all',
                    '--',
                    ...inputs.map((input) => input.name),
                ],
                { cwd: root, encoding: 'utf8' },
            ).trim() !== '');
    const bun = execFileSync('bun', ['--version'], { cwd: root, encoding: 'utf8' }).trim();
    if (
        !buildCommand<boolean>('check-bun', [`--version=${bun}`], root) ||
        process.versions.bun !== bun ||
        !/^[0-9a-f]{40}$/u.test(revision)
    ) {
        throw new Error('Browser release needs the pinned Bun runtime and source revision');
    }
    return Object.freeze({
        revision,
        dirty,
        bun,
        inputs: Object.freeze(inputs.map((input) => Object.freeze(input))),
    });
}
