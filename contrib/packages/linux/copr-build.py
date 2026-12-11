#!/usr/bin/env python3
"""Native, offline COPR build from the prepared WebUI source bundle."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess


ROOT = Path(__file__).resolve().parents[3]
RELEASE = re.compile(r'^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-(?:alpha|beta)[1-9][0-9]*)?$')
LOCAL_VERSION = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
RPM_ARCHITECTURES = {
    'i386': '386', 'i686': '386',
    'x86_64': 'amd64', 'x86_64_v2': 'amd64',
    'aarch64': 'arm64', 'riscv64': 'riscv64',
    'ppc64le': 'ppc64le', 's390x': 's390x',
}


def architecture(machine=None):
    machine = machine or platform.machine()
    try:
        return RPM_ARCHITECTURES[machine]
    except KeyError:
        raise ValueError(f'unsupported COPR architecture: {machine}') from None


def run(args, root, env=None, capture=False):
    return subprocess.run([str(arg) for arg in args], cwd=root, env=env, check=True,
                          text=True, capture_output=capture)


def release_bundle(root, version, local=False):
    if not RELEASE.fullmatch(version) and not (local and LOCAL_VERSION.fullmatch(version)):
        raise ValueError('a fixed release tag is required')
    snapshot = json.loads((root / 'source-bundle.json').read_text(encoding='utf-8'))
    if snapshot.get('schemaVersion') != 1 or snapshot.get('dirty') is not False or \
            snapshot.get('version') != version or snapshot.get('variant') != 'with-webui' or \
            not re.fullmatch(r'[0-9a-f]{64}', snapshot.get('parentSHA256', '')):
        raise ValueError('expected a clean source-with-webui bundle for the selected release')
    if not (root / 'offline/webui-build.json').is_file() or \
            not (root / 'offline/tools/go-licenses/vendor/modules.txt').is_file():
        raise ValueError('prepared WebUI and vendored licensing tool sources are required')
    return snapshot


def pam_profile(root, family):
    if family not in ('redhat', 'suse'):
        raise ValueError('unsupported native RPM PAM family')
    profile = root / ('contrib/packages/linux/pam-' + family)
    if not profile.is_file():
        raise ValueError('selected native RPM PAM profile is missing: ' + family)
    return profile


def build(root, version, edition, work, rpm_arch=None, local=False, pam_family='redhat'):
    if edition != 'extended':
        raise ValueError('COPR supports Extended only')
    snapshot = release_bundle(root, version, local)
    pam_profile(root, pam_family)
    arch = architecture(rpm_arch)
    work.mkdir(parents=True, exist_ok=False)
    binaries = work / 'bin'
    binaries.mkdir()
    env = {name: value for name, value in os.environ.items()
           if name not in {'GITHUB_TOKEN', 'GH_TOKEN', 'MISE_GITHUB_TOKEN', 'GOROOT'}
           and not name.startswith(('BIFROEST_DARWIN_', 'BIFROEST_AZURE_'))}
    env.update(GOPATH=str(work / 'gopath'), GOBIN=str(binaries),
               GOCACHE=str(work / 'go-cache'), GOMODCACHE=str(work / 'go-modules'),
               GOENV='off', GOWORK='off', GOTOOLCHAIN='local',
               GOFLAGS='-mod=vendor -buildvcs=false',
               GOPROXY='off', GOSUMDB='off', CGO_ENABLED='0',
               GOPRIVATE='', GONOPROXY='', GONOSUMDB='', GOINSECURE='',
               GOOS='linux', GOARCH=arch, GOARM='', GOARM64='', GOAMD64='v1',
               GO386='sse2' if arch == '386' else '',
               GORISCV64='rva20u64' if arch == 'riscv64' else '',
               GOPPC64='power8' if arch == 'ppc64le' else '',
               SOURCE_DATE_EPOCH=str(snapshot['sourceDateEpoch']),
               BIFROEST_SKIP_TOOL_VERSION_CHECKS='1')
    run(['go', 'run', './cmd/source-bundle', 'verify', '--profile=all'], root, env)
    stager = binaries / 'package-linux'
    run(['go', 'build', '-o', stager, './cmd/package-linux'], root, env)
    executable = work / 'bifroest'
    # build.sh selects the Go-only WebUI finalizer from the bundle metadata.
    # go-licenses is compiled from its own vendor tree; no tools are fetched.
    vendor = 'Engity GmbH (local Mock test)' if local else 'Engity GmbH (COPR)'
    run(['sh', './build.sh', '--os=linux', '--arch=' + arch, '--edition=' + edition,
         '--vendor=' + vendor, '--output=' + str(executable)], root, env)
    run([stager, '--root=' + str(root), '--binary=' + str(executable), '--arch=' + arch,
         '--edition=' + edition, '--pam-family=' + pam_family,
         '--output=' + str(work / 'payload')], root, env)
    (work / 'build.json').write_text(json.dumps({
        'version': version, 'edition': edition, 'architecture': arch,
        'revision': snapshot['revision'], 'pamFamily': pam_family,
    }, indent=2) + '\n', encoding='utf-8')


def check(root, version, edition, work, rpm_arch=None, local=False, pam_family='redhat'):
    snapshot = release_bundle(root, version, local)
    profile = pam_profile(root, pam_family)
    metadata = json.loads((work / 'build.json').read_text(encoding='utf-8'))
    expected = {'version': version, 'edition': edition,
                'architecture': architecture(rpm_arch), 'revision': snapshot['revision'],
                'pamFamily': pam_family}
    if metadata != expected:
        raise ValueError('COPR build metadata mismatch')
    binary, installed = work / 'bifroest', work / 'payload/usr/bin/bifroest'
    with binary.open('rb') as original, installed.open('rb') as staged:
        if hashlib.file_digest(original, 'sha256').digest() != hashlib.file_digest(staged, 'sha256').digest():
            raise ValueError('staged executable differs from the compiled executable')
    with profile.open('rb') as original, (work / 'payload/etc/pam.d/bifroest').open('rb') as staged:
        if hashlib.file_digest(original, 'sha256').digest() != hashlib.file_digest(staged, 'sha256').digest():
            raise ValueError('staged PAM profile differs from the selected RPM family')
    result = run([binary, 'version'], root, capture=True)
    if version not in result.stdout + result.stderr:
        raise ValueError('compiled version does not match the source bundle')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('build', 'check'):
        command = commands.add_parser(name)
        command.add_argument('--version', required=True)
        command.add_argument('--edition', choices=('extended',), required=True)
        # A 32-bit buildroot can run on a 64-bit kernel; uname is not its ABI.
        command.add_argument('--rpm-arch', choices=RPM_ARCHITECTURES, required=True)
        command.add_argument('--work', type=Path, required=True)
        command.add_argument('--local', action='store_true',
                             help='Allow a clean CI development version for a local-only RPM test.')
        command.add_argument('--pam-family', choices=('redhat', 'suse'), default='redhat')
    options = parser.parse_args()
    action = build if options.command == 'build' else check
    action(ROOT, options.version, options.edition, options.work.resolve(), options.rpm_arch,
           local=options.local, pam_family=options.pam_family)


if __name__ == '__main__':
    main()
