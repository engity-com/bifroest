#!/usr/bin/env python3
"""Prepare sources inside COPR's custom SRPM builder; never submit builds."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import urllib.parse
import urllib.request


PROJECT = 'engity-com/bifroest'
SOURCE = 'bifroest-source-with-webui-bundle.tzst'
CHECKSUMS = 'bifroest-checksums.txt'
MANIFEST = 'bifroest-release-manifest.json'
SPEC = 'contrib/packages/linux/bifroest.spec'
RELEASE = re.compile(r'v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-(?:alpha|beta)[1-9][0-9]*)?')
DIGEST = re.compile(r'[0-9a-f]{64}')
REVISION = re.compile(r'[0-9a-f]{40}')
DOWNLOAD_HOSTS = {'github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com'}


def json_object(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate JSON field')
            result[key] = value
        return result
    result = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(result, dict):
        raise ValueError('expected a JSON object')
    return result


def identity(payload):
    if set(payload) != {'schemaVersion', 'tag', 'revision', 'sourceSHA256'} or \
            type(payload['schemaVersion']) is not int or payload['schemaVersion'] != 1:
        raise ValueError('unsupported COPR release payload')
    for key, pattern in [('tag', RELEASE), ('revision', REVISION), ('sourceSHA256', DIGEST)]:
        if not isinstance(payload[key], str) or not pattern.fullmatch(payload[key]):
            raise ValueError(f'invalid release {key}')
    return payload


class DownloadRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, url):
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != 'https' or parsed.hostname not in DOWNLOAD_HOSTS or \
                parsed.username or parsed.password or parsed.port not in (None, 443):
            raise ValueError('unsafe release asset redirect')
        return super().redirect_request(request, response, code, message, headers, url)


def download(tag, name, maximum, output=None):
    url = f'https://github.com/{PROJECT}/releases/download/{tag}/{name}'
    request = urllib.request.Request(url, headers={'User-Agent': 'bifroest-copr-source'})
    opener = urllib.request.build_opener(DownloadRedirect())
    with opener.open(request, timeout=60) as response:
        if response.status != 200:
            raise ValueError('release asset download failed')
        if output is None:
            raw = response.read(maximum + 1)
            if len(raw) > maximum:
                raise ValueError('release metadata exceeds size limit')
            return raw
        size = 0
        digest = hashlib.sha256()
        with output.open('xb') as target:
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > maximum:
                    raise ValueError('source archive exceeds size limit')
                digest.update(chunk)
                target.write(chunk)
        return digest.hexdigest()


def checksum(raw, name, expected):
    entries = {}
    for line in raw.decode('utf-8').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+~-]*)', line)
        if match is None or match[2] in entries:
            raise ValueError('invalid or duplicate release checksum entry')
        entries[match[2]] = match[1]
    if entries.get(name) != expected:
        raise ValueError(f'release checksum mismatch for {name}')


def release_metadata(payload):
    identity(payload)
    raw = download(payload['tag'], MANIFEST, 2 * 1024 * 1024)
    manifest = json_object(raw)
    if type(manifest.get('schemaVersion')) is not int or manifest['schemaVersion'] != 2 or \
            manifest.get('project') != PROJECT or \
            manifest.get('version') != payload['tag'] or manifest.get('revision') != payload['revision'] or \
            manifest.get('manifestAsset') != MANIFEST or manifest.get('checksumAsset') != CHECKSUMS or \
            manifest.get('sourceWithWebUIBundle') != SOURCE:
        raise ValueError('release manifest identity mismatch')
    assets = manifest.get('assets')
    if not isinstance(assets, list) or not all(isinstance(asset, dict) for asset in assets):
        raise ValueError('invalid release asset inventory')
    sources = [asset for asset in assets if asset.get('name') == SOURCE]
    if len(sources) != 1 or sources[0].get('digest') != 'sha256:' + payload['sourceSHA256'] or \
            sources[0].get('mediaType') != 'application/tar+zstd':
        raise ValueError('prepared source digest differs from the release build')
    checksums = download(payload['tag'], CHECKSUMS, 1024 * 1024)
    checksum(checksums, MANIFEST, hashlib.sha256(raw).hexdigest())
    checksum(checksums, SOURCE, payload['sourceSHA256'])
    return checksums


def bundle_metadata(archive):
    """Read two bounded regular files without extracting or executing sources."""
    selected = {'source-bundle.json': 16 * 1024 * 1024, SPEC: 256 * 1024}
    result = {}
    process = subprocess.Popen(['zstd', '-dc', '--', str(archive)],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        with tarfile.open(fileobj=process.stdout, mode='r|') as bundle:
            expanded = count = 0
            for entry in bundle:
                count += 1
                expanded += entry.size
                if count > 200000 or expanded > 2 * 1024 * 1024 * 1024:
                    raise ValueError('source archive inventory exceeds size limit')
                if entry.name not in selected:
                    continue
                if entry.name in result or not entry.isfile() or not 0 <= entry.size <= selected[entry.name]:
                    raise ValueError('invalid or duplicate source metadata member')
                result[entry.name] = bundle.extractfile(entry).read()
        # Drain only tar padding, so zstd can finish without a broken pipe.
        padding = 0
        while chunk := process.stdout.read(65536):
            padding += len(chunk)
            if padding > 1024 * 1024 or any(chunk):
                raise ValueError('unexpected trailing source archive data')
        if process.wait(timeout=60) != 0 or set(result) != set(selected):
            raise ValueError('incomplete source archive metadata')
        return result
    finally:
        process.stdout.close()
        if process.poll() is None:
            process.kill()
        process.wait()


def render_spec(files, payload):
    snapshot = json_object(files['source-bundle.json'])
    if type(snapshot.get('schemaVersion')) is not int or snapshot['schemaVersion'] != 1 or \
            snapshot.get('dirty') is not False or \
            snapshot.get('version') != payload['tag'] or snapshot.get('revision') != payload['revision'] or \
            snapshot.get('variant') != 'with-webui' or \
            type(snapshot.get('sourceDateEpoch')) is not int or snapshot['sourceDateEpoch'] < 0 or \
            not isinstance(snapshot.get('parentSHA256'), str) or not DIGEST.fullmatch(snapshot['parentSHA256']):
        raise ValueError('source snapshot identity mismatch')
    inventory = snapshot.get('files')
    if not isinstance(inventory, list) or not all(isinstance(entry, dict) for entry in inventory):
        raise ValueError('invalid source file inventory')
    entries = [entry for entry in inventory if entry.get('name') == SPEC]
    original = files[SPEC]
    if len(entries) != 1 or entries[0].get('sha256') != hashlib.sha256(original).hexdigest() or \
            entries[0].get('size') != len(original) or entries[0].get('mode') != 0o644:
        raise ValueError('Spec differs from its source inventory')
    # Also handle the static version line in already published source bundles.
    pattern = r'(?m)^%global upstream_version (?:@UPSTREAM_VERSION@|[0-9][A-Za-z0-9.-]*)$'
    spec, count = re.subn(pattern, '%global upstream_version ' + payload['tag'][1:], original.decode('utf-8'))
    if count != 1 or '@UPSTREAM_VERSION@' in spec:
        raise ValueError('expected exactly one upstream version definition')
    return spec


def prepare(payload, resultdir):
    identity(payload)
    names = [SOURCE, CHECKSUMS, 'bifroest.spec']
    resultdir.mkdir(parents=True, exist_ok=True)
    if any((resultdir / name).exists() or (resultdir / name).is_symlink() for name in names):
        raise ValueError('refusing to overwrite existing COPR sources')
    with TemporaryDirectory(prefix='.bifroest-copr-', dir=resultdir) as temporary:
        stage = Path(temporary)
        checksums = release_metadata(payload)
        archive = stage / SOURCE
        if download(payload['tag'], SOURCE, 512 * 1024 * 1024, archive) != payload['sourceSHA256']:
            raise ValueError('downloaded source archive digest mismatch')
        spec = render_spec(bundle_metadata(archive), payload)
        (stage / CHECKSUMS).write_bytes(checksums)
        (stage / 'bifroest.spec').write_text(spec, encoding='utf-8')
        for name in names:
            (stage / name).rename(resultdir / name)
    print(f'Prepared COPR sources for {payload["tag"]} at {payload["revision"]}')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, default=Path('hook_payload'))
    parser.add_argument('--resultdir', type=Path, default=Path(os.getenv('COPR_RESULTDIR', '.')))
    args = parser.parse_args(argv)
    if args.payload.stat().st_size > 4096:
        raise ValueError('COPR payload exceeds size limit')
    prepare(identity(json_object(args.payload.read_bytes())), args.resultdir)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, tarfile.TarError, subprocess.SubprocessError) as error:
        print(f'COPR: {error}', file=sys.stderr)
        sys.exit(1)
