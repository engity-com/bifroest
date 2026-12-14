#!/usr/bin/env python3
"""Build a local-only RPM from this checkout's unchanged prepared CI archive."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
from tempfile import mkdtemp
from threading import Timer


ROOT = Path(__file__).resolve().parents[3]
REPO = 'engity-com/bifroest'
SOURCE = 'bifroest-source-with-webui-bundle.tzst'
SPEC = 'contrib/packages/linux/bifroest.spec'
MAX_ARCHIVE = 512 * 1024 * 1024
HEX40 = re.compile(r'[0-9a-f]{40}')
HEX64 = re.compile(r'[0-9a-f]{64}')
VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')
NATIVE_CHROOTS = {
    'almalinux-9': ('x86_64', 'aarch64', 'ppc64le', 's390x'),
    'alma+epel-9': ('x86_64', 'aarch64', 'ppc64le', 's390x'),
    'amazonlinux-2023': ('x86_64', 'aarch64'),
    'amazonlinux-2027': ('x86_64', 'aarch64'),
    'opensuse-leap-16.0': ('x86_64', 'aarch64', 'ppc64le', 's390x'),
    'opensuse-tumbleweed': ('x86_64', 'aarch64', 'ppc64le'),
}


def json_object(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f'duplicate JSON field: {key}')
            result[key] = value
        return result
    result = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(result, dict):
        raise ValueError('expected a JSON object')
    return result


def git(root, *args):
    return subprocess.check_output(['git', *args], cwd=root, timeout=30)


def checkout(root):
    if git(root, 'status', '--porcelain', '--untracked-files=all'):
        raise ValueError('commit or preserve checkout changes first; local tests require a clean checkout')
    revision = git(root, 'rev-parse', 'HEAD').decode().strip()
    if not HEX40.fullmatch(revision):
        raise ValueError('expected a SHA-1 Git checkout')
    files = {}
    for entry in git(root, 'ls-tree', '-rz', '--full-tree', 'HEAD').split(b'\0'):
        if not entry:
            continue
        metadata, name = entry.split(b'\t', 1)
        mode, kind, digest = metadata.decode().split()
        if kind != 'blob' or mode not in ('100644', '100755'):
            raise ValueError(f'unsupported Git source type: {name!r}')
        files[name.decode()] = (int(mode[-3:], 8), digest)
    return revision, files


def gh_args(endpoint):
    # All API calls are GETs against one fixed repository, never build submission.
    return ['gh', 'api', '--hostname', 'github.com', '--method', 'GET',
            f'repos/{REPO}/{endpoint}']


def api(endpoint):
    raw = subprocess.check_output(gh_args(endpoint), timeout=60)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError('oversized GitHub API response')
    return json_object(raw)


def ci_artifact(revision):
    runs = api('actions/workflows/ci.yml/runs?event=pull_request&head_sha=' +
               revision + '&per_page=20')['workflow_runs']
    runs = [run for run in runs if run['head_sha'] == revision]
    if not runs:
        raise ValueError('no PR CI run for this exact commit; push the branch and open/update its PR first')
    run = max(runs, key=lambda item: item['id'])
    result = api(f'actions/runs/{run["id"]}/artifacts?name={SOURCE}&per_page=100')
    artifacts = [item for item in result['artifacts'] if item['name'] == SOURCE]
    if len(artifacts) != 1:
        raise ValueError(f'prepared WebUI archive not available in CI run {run["id"]}; '
                         'wait for its Browser assets and inventory job, then rerun (no release needed)')
    artifact = artifacts[0]
    if artifact['expired'] is not False or type(artifact['id']) is not int or artifact['id'] <= 0 or \
            type(artifact['size_in_bytes']) is not int or not 0 < artifact['size_in_bytes'] <= MAX_ARCHIVE or \
            not re.fullmatch(r'sha256:[0-9a-f]{64}', artifact.get('digest') or '') or \
            artifact.get('workflow_run', {}).get('head_sha') != revision or \
            artifact.get('workflow_run', {}).get('id') != run['id']:
        raise ValueError('expired, oversized or unbound CI artifact')
    return run['id'], artifact


def download(artifact, output):
    digest, size = hashlib.sha256(), 0
    with output.open('xb') as target:
        process = subprocess.Popen(gh_args(f'actions/artifacts/{artifact["id"]}/zip'),
                                   stdout=subprocess.PIPE)
        timeout = Timer(300, process.kill)
        timeout.start()
        try:
            while raw := process.stdout.read(1024 * 1024):
                size += len(raw)
                if size > artifact['size_in_bytes']:
                    raise ValueError('CI download exceeds its declared size')
                digest.update(raw)
                target.write(raw)
            if process.wait(timeout=30):
                raise ValueError('CI artifact download failed or timed out')
        finally:
            timeout.cancel()
            timeout.join()
            process.stdout.close()
            if process.poll() is None:
                process.kill()
                process.wait()
    expected = artifact['digest'].removeprefix('sha256:')
    if size != artifact['size_in_bytes'] or digest.hexdigest() != expected:
        raise ValueError('CI artifact size/SHA256 mismatch; no archive metadata was read')
    return expected


def safe_name(name):
    return isinstance(name, str) and name not in ('', '.', '.git') and \
        not name.startswith(('/', '.git/')) and not any(c in name for c in '\\:\0\r\n') and \
        all(part not in ('', '.', '..') for part in name.split('/'))


def verify_archive(filename, tracked):
    """Stream/hash every member; never extract or execute downloaded source."""
    process = subprocess.Popen(['zstd', '-q', '-d', '-c', '--', str(filename)],
                               stdout=subprocess.PIPE)
    captured = {}
    try:
        with tarfile.open(fileobj=process.stdout, mode='r|') as archive:
            first = archive.next()
            if first is None or first.name != 'source-bundle.json' or not first.isreg() or \
                    not 0 < first.size <= 64 * 1024 * 1024:
                raise ValueError('expected a bounded source manifest as the first archive member')
            with archive.extractfile(first) as source:
                snapshot = json_object(source.read())
            if type(snapshot.get('schemaVersion')) is not int or snapshot['schemaVersion'] != 1 or \
                    snapshot.get('dirty') is not False or \
                    not HEX40.fullmatch(snapshot.get('revision', '')) or \
                    not VERSION.fullmatch(snapshot.get('version', '')) or \
                    type(snapshot.get('sourceDateEpoch')) is not int or snapshot['sourceDateEpoch'] < 0 or \
                    snapshot.get('variant') != 'with-webui' or \
                    not HEX64.fullmatch(snapshot.get('parentSHA256', '')):
                raise ValueError('a clean, revision-bound prepared WebUI source bundle is required')
            inventory, previous, total = {}, '', 0
            for entry in snapshot['files']:
                name = entry['name']
                if not safe_name(name) or name == 'source-bundle.json' or name <= previous or \
                        type(entry['mode']) is not int or entry['mode'] not in (0o644, 0o755) or \
                        type(entry['size']) is not int or \
                        not 0 <= entry['size'] <= 256 * 1024 * 1024 or \
                        not HEX64.fullmatch(entry['sha256']):
                    raise ValueError(f'invalid source inventory entry: {name!r}')
                previous = name
                total += entry['size']
                if total > 8 * 1024 * 1024 * 1024:
                    raise ValueError('oversized unpacked source inventory')
                member = archive.next()
                if member is None or not member.isreg() or member.name != name or \
                        member.size != entry['size'] or member.mode != entry['mode']:
                    raise ValueError(f'archive member differs from inventory: {name}')
                limit = {SPEC: 256 * 1024, 'offline/webui-build.json': 512 * 1024}.get(name)
                if limit is not None and member.size > limit:
                    raise ValueError(f'oversized metadata: {name}')
                content, blob = hashlib.sha256(), hashlib.sha1(usedforsecurity=False)
                blob.update(f'blob {member.size}\0'.encode())
                parts = []
                with archive.extractfile(member) as source:
                    while raw := source.read(1024 * 1024):
                        content.update(raw)
                        blob.update(raw)
                        if limit is not None:
                            parts.append(raw)
                if content.hexdigest() != entry['sha256']:
                    raise ValueError(f'archive content SHA256 mismatch: {name}')
                if name in tracked and tracked[name] != (entry['mode'], blob.hexdigest()):
                    raise ValueError(f'CI sources do not match the checked-out Git tree: {name}')
                if limit is not None:
                    captured[name] = b''.join(parts)
                inventory[name] = entry
            if archive.next() is not None:
                raise ValueError('unlisted archive member')
        # Also validate zstd's checksum/end-of-stream.
        trailing = 0
        while raw := process.stdout.read(1024 * 1024):
            trailing += len(raw)
            if trailing > 1024 * 1024 or any(raw):
                raise ValueError('unexpected trailing archive data')
        if process.wait(timeout=30):
            raise ValueError('truncated or invalid zstd stream')
    finally:
        process.stdout.close()
        if process.poll() is None:
            process.kill()
            process.wait()
    if set(tracked) - inventory.keys():
        raise ValueError('CI archive omits checked-out Git source files')
    ui = json_object(captured['offline/webui-build.json'])
    if ui.get('schema') != 'bifroest-browser-ui-v1' or ui.get('revision') != snapshot['revision'] or \
            ui.get('dirty') is not False:
        raise ValueError('prepared WebUI revision/cleanliness mismatch')
    assets = {'pkg/webui/assets/' + item['name']: item for item in ui['assets']}
    for name, item in [(item['name'], item) for item in ui['inputs']] + list(assets.items()):
        entry = inventory.get(name)
        if entry is None or entry['size'] != item['bytes'] or entry['sha256'] != item['sha256']:
            raise ValueError(f'prepared WebUI input/asset is not bound to the source inventory: {name}')
    for name in inventory.keys() - tracked.keys():
        if name.startswith(('vendor/', 'offline/')) or name in assets:
            continue
        template = 'cmd/source-bundle/templates/' + name
        if name not in ('build.sh', 'build.cmd', 'build.ps1') or \
                inventory.get(template, {}).get('sha256') != inventory[name]['sha256'] or \
                inventory[name]['mode'] != (0o755 if name == 'build.sh' else 0o644):
            raise ValueError(f'unexpected project source outside the checked-out Git tree: {name}')
    for name in (SPEC, 'vendor/modules.txt', 'offline/tools/go-licenses/vendor/modules.txt'):
        if name not in inventory:
            raise ValueError(f'missing offline source input: {name}')
    return snapshot, captured[SPEC].decode()


def local_spec(original, snapshot):
    changes = {
        '%global upstream_version @UPSTREAM_VERSION@': '%global upstream_version 0.0.0',
        '%global upstream_tag v%{upstream_version}': '%global upstream_tag ' + snapshot['version'],
        'Release:        1%{?dist}':
            f'Release:        0.local.{snapshot["sourceDateEpoch"]}.{snapshot["revision"][:12]}%{{?dist}}',
        'Source0:        https://github.com/engity-com/bifroest/releases/download/%{upstream_tag}/' + SOURCE:
            'Source0:        ' + SOURCE,
        'Source1:        https://github.com/engity-com/bifroest/releases/download/%{upstream_tag}/bifroest-checksums.txt':
            'Source1:        bifroest-checksums.txt',
        'copr-build.py build \\': 'copr-build.py build --local \\',
        'copr-build.py check \\': 'copr-build.py check --local \\',
    }
    for before, after in changes.items():
        if original.count(before) != 1:
            raise ValueError(f'unexpected Spec template; expected one {before!r}')
        original = original.replace(before, after)
    return '# Local test only; never upload or publish this SRPM/RPM.\n' + original


def native_chroot(chroot):
    machine = platform.machine()
    if machine not in ('x86_64', 'aarch64', 'ppc64le', 's390x'):
        raise ValueError('a supported native Linux architecture is required')
    allowed = [family + '-' + machine for family, arches in NATIVE_CHROOTS.items() if machine in arches]
    if chroot not in allowed:
        raise ValueError('choose a supported native chroot: ' + ', '.join(allowed))
    return chroot


def prepare(root, chroot, output_parent):
    revision, tracked = checkout(root)
    run_id, artifact = ci_artifact(revision)
    output_parent.mkdir(parents=True, exist_ok=True)
    output = Path(mkdtemp(prefix=revision[:12] + '-', dir=output_parent))
    for name in ('SOURCES', 'SPECS', 'srpm-result', 'rpm-result'):
        (output / name).mkdir()
    print(f'CI run {run_id}; local results: {output}', flush=True)
    archive = output / 'SOURCES' / SOURCE
    digest = download(artifact, archive)
    snapshot, spec = verify_archive(archive, tracked)
    (output / 'SOURCES/bifroest-checksums.txt').write_text(digest + '  ' + SOURCE + '\n')
    (output / 'SPECS/bifroest.spec').write_text(local_spec(spec, snapshot))
    # A private root name avoids cleaning/reusing unrelated Mock work.
    config = f"""include('/etc/mock/{chroot}.cfg')
config_opts['root'] = {('bifroest-local-' + output.name)!r}
config_opts['rpmbuild_networking'] = False
config_opts['environment'].update({{'GOMAXPROCS': '1', 'GOMEMLIMIT': '96MiB', 'GOGC': '20'}})
config_opts['macros']['%_smp_build_ncpus'] = '1'
"""
    (output / 'mock.cfg').write_text(config)
    (output / 'local-build.json').write_text(json.dumps({
        'repository': REPO, 'checkoutRevision': revision, 'sourceRevision': snapshot['revision'],
        'version': snapshot['version'], 'sourceSHA256': digest,
        'runID': run_id, 'artifactID': artifact['id'], 'chroot': chroot,
    }, indent=2) + '\n')
    print(f'Verified unchanged CI source bundle: {snapshot["version"]} / {snapshot["revision"]}', flush=True)
    return output


def build(output):
    env = {name: value for name, value in os.environ.items()
           if name not in ('GITHUB_TOKEN', 'GH_TOKEN', 'MISE_GITHUB_TOKEN')
           and not name.startswith(('BIFROEST_DARWIN_', 'BIFROEST_AZURE_'))}
    common = ['mock', '-r', str(output / 'mock.cfg')]
    subprocess.run(common + ['--buildsrpm', '--spec', str(output / 'SPECS/bifroest.spec'),
                            '--sources', str(output / 'SOURCES'),
                            '--resultdir', str(output / 'srpm-result')], env=env, check=True)
    srpms = list((output / 'srpm-result').glob('*.src.rpm'))
    if len(srpms) != 1:
        raise ValueError('expected exactly one locally generated SRPM')
    subprocess.run(common + ['--rebuild', str(srpms[0]),
                            '--resultdir', str(output / 'rpm-result')], env=env, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--chroot', default='alma+epel-9-' + platform.machine())
    parser.add_argument('--output-parent', type=Path, default=ROOT / 'var/copr-local')
    parser.add_argument('--prepare-only', action='store_true',
                        help='Download/verify sources and write the local Spec/config; do not invoke Mock.')
    options = parser.parse_args()
    if sys.version_info < (3, 12):
        parser.error('Python >= 3.12 required')
    if platform.system() != 'Linux':
        parser.error('native Linux Mock host required')
    chroot = native_chroot(options.chroot)
    for command in ('git', 'gh', 'zstd') + (() if options.prepare_only else ('mock',)):
        if shutil.which(command) is None:
            parser.error(f'required host tool is missing: {command}')
    output = prepare(ROOT, chroot, options.output_parent.resolve())
    if not options.prepare_only:
        build(output)
    print(f'Local-only outputs and logs: {output}', flush=True)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error)) from error
