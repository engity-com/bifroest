import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { type ParseError, parse } from 'jsonc-parser';

export interface FrontendComponent {
    name: string;
    version: string;
    license: string;
    integrity: string;
    licenseTextSource: string;
}

export interface VendoredAsset extends FrontendComponent {
    source: string;
    upstreamPathSHA256: string;
}

export interface FrontendComponents {
    schema: string;
    components: FrontendComponent[];
    vendoredAssets?: VendoredAsset[];
    localBundlingPatches: { component: string; description: string }[];
}

interface PackageMetadata {
    name: string;
    version: string;
    license: string;
    dependencies?: Record<string, string>;
}

interface BunDependencies {
    dependencies?: Record<string, string>;
    peerDependencies?: Record<string, string>;
    optionalDependencies?: Record<string, string>;
    optionalPeers?: string[];
}

interface BunLock {
    lockfileVersion: number;
    configVersion: number;
    workspaces: { '': BunDependencies };
    packages: Record<string, [string, string, BunDependencies, string]>;
}

const packageName = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;
const version = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

function productionDependencies(root: string, bundledModules: readonly string[] = []) {
    const errors: ParseError[] = [];
    const lock = parse(readFileSync(join(root, 'bun.lock'), 'utf8'), errors, {
        allowTrailingComma: true,
    }) as BunLock;
    if (
        errors.length !== 0 ||
        lock?.lockfileVersion !== 2 ||
        ![0, 1].includes(lock.configVersion) ||
        Object.keys(lock.workspaces ?? {}).join() !== '' ||
        lock.workspaces?.[''] === undefined ||
        lock.packages === null ||
        typeof lock.packages !== 'object' ||
        Array.isArray(lock.packages)
    ) {
        throw new Error('Unsupported or malformed Bun lockfile');
    }
    // Bun's hoisted lock keys are package chains (including scoped names).
    // Resolve each child from its actual ancestor, never from the root by guess.
    const chains = new Map<string, string[]>();
    for (const key of Object.keys(lock.packages)) {
        const parts = key.split('/');
        const chain = [];
        while (parts.length) {
            const first = parts.shift();
            if (first === undefined) {
                throw new Error('Unsupported Bun package resolution');
            }
            const name = first.startsWith('@') ? `${first}/${parts.shift()}` : first;
            if (!packageName.test(name)) {
                throw new Error('Unsupported Bun package resolution');
            }
            chain.push(name);
        }
        chains.set(key, chain);
    }
    const manifest = JSON.parse(
        readFileSync(join(root, 'package.json'), 'utf8'),
    ) as PackageMetadata;
    const direct = manifest.dependencies ?? {};
    const pinned = lock.workspaces[''].dependencies ?? {};
    if (
        Object.keys(direct).length !== Object.keys(pinned).length ||
        Object.entries(direct).some(([name, range]) => pinned[name] !== range)
    ) {
        throw new Error('Frontend manifest and Bun lockfile dependencies differ');
    }
    const selected = new Map<
        string,
        { directory: string; metadata: PackageMetadata; integrity: string }
    >();
    const visited = new Set<string>();
    function visit(name: string, optional = false, parent: string[] = []): void {
        if (!packageName.test(name)) {
            throw new Error(`Unsupported frontend dependency name: ${name}`);
        }
        let key = name;
        for (let depth = parent.length; depth >= 0; depth--) {
            const candidate = [...parent.slice(0, depth), name].join('/');
            if (chains.has(candidate)) {
                key = candidate;
                break;
            }
        }
        if (visited.has(key)) {
            return;
        }
        const chain = chains.get(key) ?? [name];
        const directory = join(root, ...chain.flatMap((part) => ['node_modules', part]));
        if (optional && !existsSync(join(directory, 'package.json'))) {
            return;
        }
        const entry = lock.packages[key];
        const metadata = JSON.parse(
            readFileSync(join(directory, 'package.json'), 'utf8'),
        ) as PackageMetadata;
        const integrity = entry?.[3];
        if (
            !Array.isArray(entry) ||
            entry.length !== 4 ||
            entry[2] === null ||
            typeof entry[2] !== 'object' ||
            Array.isArray(entry[2]) ||
            entry[0] !== `${name}@${metadata.version}` ||
            typeof metadata.version !== 'string' ||
            !version.test(metadata.version) ||
            metadata.name !== name ||
            typeof metadata.license !== 'string' ||
            typeof integrity !== 'string' ||
            !/^sha512-[A-Za-z0-9+/]{86}==$/.test(integrity)
        ) {
            throw new Error(`Frontend dependency/lock/license metadata is inconsistent: ${name}`);
        }
        visited.add(key);
        const identity = `${name}@${metadata.version}`;
        if (selected.has(identity) && selected.get(identity)?.integrity !== integrity) {
            throw new Error('Conflicting frontend archive integrities');
        }
        selected.set(identity, { directory, metadata, integrity });
        const details = entry[2];
        const optionalPeers = new Set(details.optionalPeers ?? []);
        for (const child of Object.keys(details.dependencies ?? {})) {
            visit(child, false, chain);
        }
        for (const child of Object.keys(details.peerDependencies ?? {})) {
            visit(child, optionalPeers.has(child), chain);
        }
        for (const child of Object.keys(details.optionalDependencies ?? {})) {
            visit(child, true, chain);
        }
    }
    for (const name of Object.keys(direct)) {
        visit(name);
    }
    // A package declared as a devDependency can still contribute browser code.
    // Retain every real npm package seen in emitted chunks, without pulling its
    // unrelated build-tool dependency graph back into the prepared source bundle.
    for (const module of bundledModules) {
        const path = module.split('?')[0] ?? '';
        if (!isAbsolute(path) || !path.replaceAll('\\', '/').includes('/node_modules/')) {
            continue;
        }
        let directory = dirname(path);
        while (relative(root, directory).replaceAll('\\', '/').startsWith('node_modules/')) {
            const filename = join(directory, 'package.json');
            if (existsSync(filename)) {
                const metadata = JSON.parse(readFileSync(filename, 'utf8')) as PackageMetadata;
                if (typeof metadata.name === 'string' && typeof metadata.version === 'string') {
                    const identity = `${metadata.name}@${metadata.version}`;
                    const entry = Object.values(lock.packages).find(
                        (entry) => entry[0] === identity,
                    );
                    const integrity = entry?.[3];
                    if (
                        !packageName.test(metadata.name) ||
                        !version.test(metadata.version) ||
                        typeof metadata.license !== 'string' ||
                        typeof integrity !== 'string' ||
                        !/^sha512-[A-Za-z0-9+/]{86}==$/.test(integrity)
                    ) {
                        throw new Error(
                            `Emitted npm source lacks locked license evidence: ${identity}`,
                        );
                    }
                    selected.set(identity, { directory, metadata, integrity });
                    break;
                }
            }
            directory = dirname(directory);
        }
    }
    return [...selected].sort(([left], [right]) => left.localeCompare(right, 'en-US'));
}

// Conservative production dependency inventory (not a claim about exact
// tree-shaken module usage). Never include compiler/browser-test dependencies.
export function writeFrontendNotices(
    output: URL,
    root = fileURLToPath(new URL('../', import.meta.url)),
    bundledModules: readonly string[] = [],
): void {
    const supplements = JSON.parse(readFileSync(join(root, 'licenses/supplements.json'), 'utf8'));
    const components: FrontendComponent[] = [];
    const sections = [];
    const vendoredAssets: VendoredAsset[] = [];
    for (const [, { directory, metadata, integrity }] of productionDependencies(
        root,
        bundledModules,
    )) {
        const files = readdirSync(directory)
            .filter((name) => /^(?:licen[sc]e|copying)(?:$|[._-])/i.test(name))
            .sort();
        let source = 'npm archive';
        let text: string;
        if (files.length === 0) {
            const supplement = supplements[`${metadata.name}@${metadata.version}`];
            if (supplement === undefined || supplement.license !== metadata.license) {
                throw new Error(`Frontend dependency license text missing: ${metadata.name}`);
            }
            const bytes = readFileSync(join(root, 'licenses', supplement.file));
            if (createHash('sha256').update(bytes).digest('hex') !== supplement.sha256) {
                throw new Error('Frontend license supplement hash mismatch');
            }
            source = supplement.source;
            text = `${supplement.note}\n${bytes.toString('utf8')}`;
        } else {
            text = files
                .map((name) => `${name}\n${readFileSync(join(directory, name), 'utf8')}`)
                .join('\n');
        }
        sections.push(
            `${metadata.name}@${metadata.version}\nLicense: ${metadata.license}\nLicense text source: ${source}\n${text}`,
        );
        components.push({
            name: metadata.name,
            version: metadata.version,
            license: metadata.license,
            integrity,
            licenseTextSource: source,
        });
    }
    for (const [symbol, file, upstreamPathSHA256] of [
        [
            'left_panel_close',
            'LeftPanelCloseIcon',
            '909577477a457f6902f6000398429358f32e11333146c050e80bb8abd9e4946f',
        ],
        [
            'license',
            'LicenseIcon',
            '2210021c3f42ffbcb69bfc10cf3a675b31d40d5d474acc72bb9648541a9ee71c',
        ],
        [
            '123',
            'DirectServerIcon',
            'f0bff2ee8ae8a0a8f3cc156c9637236e298252343672d8c7a1b6fc4bb720b705',
        ],
    ] as const) {
        const symbolFile = join(root, `src/ui/${file}.tsx`);
        if (!existsSync(symbolFile)) {
            continue;
        }
        const bytes = readFileSync(symbolFile);
        const path = bytes.toString('utf8').match(/<path\s+d="([^"]+)"/u)?.[1];
        if (
            path === undefined ||
            createHash('sha256').update(path).digest('hex') !== upstreamPathSHA256
        ) {
            throw new Error('Unreviewed Material Symbols SVG path');
        }
        const source = `https://github.com/google/material-design-icons/tree/master/symbols/web/${symbol}`;
        vendoredAssets.push({
            name: `Google Material Symbols / ${symbol}`,
            version: '24px outlined',
            license: 'Apache-2.0',
            integrity: `sha256-${createHash('sha256').update(bytes).digest('base64')}`,
            licenseTextSource: 'vendored SVG path; upstream content hash recorded separately',
            source,
            upstreamPathSHA256,
        });
        sections.push(
            `Google Material Symbols / ${symbol} (24px outlined)\nCopyright Google LLC; MUI adapter Copyright 2026 Engity GmbH\nLicense: Apache-2.0\nSource: ${source}\nSVG path SHA256: ${upstreamPathSHA256}\n${readFileSync(new URL('../../LICENSE', import.meta.url), 'utf8')}`,
        );
    }
    writeFileSync(
        new URL('third-party-licenses.txt', output),
        `Browser UI production dependency notices\n\n${sections.join('\n\n====================\n\n')}`,
    );
    writeFileSync(
        new URL('frontend-licenses.txt', output),
        `Browser UI production dependency notices\n\n${sections.join('\n\n====================\n\n')}`,
    );
    writeFileSync(
        new URL('frontend-components.json', output),
        `${JSON.stringify(
            {
                schema: 'bifroest-frontend-components-v1',
                components,
                vendoredAssets,
                localBundlingPatches: [
                    {
                        component: '@xterm/xterm@6.0.0',
                        description:
                            'Parenthesize documentOverride fallback in CoreBrowserService initialization; see web/scripts/README.md.',
                    },
                ],
            },
            null,
            2,
        )}\n`,
    );
}
