import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream, existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

// Bootstrap-safe: only Bun/Node built-ins, no node_modules and no nested MISE.
export async function installWeb(root = fileURLToPath(new URL('../../', import.meta.url))) {
    const cwd = join(root, 'web');
    const manifestPath = join(root, 'source-bundle.json');
    if (!existsSync(manifestPath)) {
        await run(['install', '--frozen-lockfile', '--ignore-scripts'], cwd, process.env);
        return;
    }
    const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
    if (
        manifest.schemaVersion !== 1 ||
        (process.env.BIFROEST_SKIP_TOOL_VERSION_CHECKS !== '1' &&
            manifest.tools?.bun !== process.versions.bun)
    ) {
        throw new Error('Offline frontend install requires the source bundle’s pinned Bun');
    }
    const pack = `offline/frontend/${process.platform}.pack`;
    for (const name of ['web/package.json', 'web/bun.lock', 'web/bunfig.toml', pack]) {
        const expected = manifest.files.find((file: { name: string }) => file.name === name);
        if (expected === undefined) {
            throw new Error(`Missing offline frontend input: ${name}`);
        }
        const hash = createHash('sha256');
        let size = 0;
        for await (const chunk of createReadStream(join(root, name))) {
            hash.update(chunk);
            size += chunk.length;
        }
        if (hash.digest('hex') !== expected.sha256 || size !== expected.size) {
            throw new Error(`Offline frontend input changed: ${name}`);
        }
    }
    const cacheRoot = join(root, '.cache', 'source-bundle');
    await mkdir(cacheRoot, { recursive: true });
    const cache = await mkdtemp(join(cacheRoot, 'install-'));
    try {
        // Never trust a global or restored package cache. A new local cache also
        // keeps hardlinks on the same filesystem as node_modules.
        const env = { ...process.env, BUN_INSTALL_CACHE_DIR: cache };
        await run(['pm', 'cache', 'unpack', join(root, pack)], cwd, env);
        await run(
            ['install', '--offline', '--frozen-lockfile', '--ignore-scripts', '--force'],
            cwd,
            env,
        );
    } finally {
        await rm(cache, { recursive: true, force: true });
    }
}

async function run(args: string[], cwd: string, env: NodeJS.ProcessEnv) {
    await new Promise<void>((resolve, reject) => {
        // process.execPath is the pinned Bun executable, not a Node runtime.
        const child = spawn(process.execPath, args, { cwd, env, stdio: 'inherit' });
        child.once('error', reject);
        child.once('exit', (status, signal) => {
            if (status === 0) {
                resolve();
            } else {
                reject(new Error(`bun ${args[0]} failed with status ${status ?? signal}`));
            }
        });
    });
}

if (import.meta.main) {
    await installWeb();
}
