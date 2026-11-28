import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

// Bootstrap the build helper for the host, not the requested target. Keep the
// target in arguments so GOOS/GOARCH cannot cross-compile `go run` itself.
export function singleBuildEnvironment(environment: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
    const result: NodeJS.ProcessEnv = {
        ...environment,
        GOENV: 'off',
        GOWORK: 'off',
        CGO_ENABLED: '0',
    };
    for (const name of [
        'GOOS',
        'GOARCH',
        'GOARM',
        'GOARM64',
        'GOAMD64',
        'GO386',
        'GORISCV64',
        'GITHUB_TOKEN',
        'GH_TOKEN',
    ]) {
        delete result[name];
    }
    for (const name of Object.keys(result)) {
        if (name.startsWith('BIFROEST_DARWIN_')) {
            delete result[name];
        }
    }
    return result;
}

export function singleBuildArguments(
    environment: NodeJS.ProcessEnv,
    hostOS: string,
    hostArch: string,
    args: string[],
): string[] {
    return [
        'run',
        './cmd/build',
        'build-binary-single',
        `--os=${environment.GOOS || hostOS}`,
        `--arch=${environment.GOARCH || hostArch}`,
        `--arm=${environment.GOARM || ''}`,
        ...args,
    ];
}

if (import.meta.main) {
    const cwd = fileURLToPath(new URL('../../', import.meta.url));
    const env = singleBuildEnvironment(process.env);
    const [hostOS, hostArch] = execFileSync('go', ['env', 'GOHOSTOS', 'GOHOSTARCH'], {
        cwd,
        env,
        encoding: 'utf8',
    })
        .trim()
        .split(/\s+/u);
    if (!hostOS || !hostArch) {
        throw new Error('Cannot determine the Go build host');
    }
    const result = spawnSync(
        'go',
        singleBuildArguments(process.env, hostOS, hostArch, process.argv.slice(2)),
        { cwd, env, stdio: 'inherit' },
    );
    if (result.error) {
        throw result.error;
    }
    process.exit(result.status ?? 1);
}
