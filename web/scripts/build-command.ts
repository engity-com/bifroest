import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const repository = fileURLToPath(new URL('../../', import.meta.url));

// JSON transport only. Tool-catalog validation and license policy belong to Go.
// Run the helper on the host even when its caller is cross-compiling WASM.
export function buildCommand<T>(command: string, args: string[] = [], root = repository): T {
    return JSON.parse(
        execFileSync('go', ['run', '-buildvcs=false', './cmd/build-single', command, ...args], {
            cwd: root,
            env: {
                ...process.env,
                GOOS: '',
                GOARCH: '',
                GOARM: '',
                GOARM64: '',
                GOAMD64: '',
                GO386: '',
                GORISCV64: '',
                CGO_ENABLED: '0',
                GOENV: 'off',
                GOWORK: 'off',
                GOTOOLCHAIN: 'local',
            },
            encoding: 'utf8',
            maxBuffer: 8 << 20,
        }),
    ) as T;
}

export interface BrowserGoLicenseModule {
    module: string;
    license: string;
    files: { path: string; sha256: string; text: string }[];
}

export interface SourceInfo {
    kind: 'bundle' | 'git' | 'provided';
    revision: string;
    dirty: boolean;
    sourceDateEpoch?: number;
    files?: string[];
    inputs?: { name: string; sha256: string; size: number; mode: number }[];
}
