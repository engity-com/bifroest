#!/usr/bin/env python3
"""Prepare COPR sources from a verified release digest."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

SOURCE = 'bifroest-source-with-webui-bundle.tzst'
SPEC = 'contrib/packages/linux/bifroest.spec'
CHECKSUMS = 'bifroest-checksums.txt'


def json_object(raw):
    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError('duplicate JSON field')
        return dict(pairs)
    result = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(result, dict):
        raise ValueError('expected a JSON object')
    return result


def identity(payload):
    patterns = {
        'tag': r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(alpha|beta)[1-9][0-9]*)?',
        'revision': r'[0-9a-f]{40}', 'sourceSHA256': r'[0-9a-f]{64}'}
    if set(payload) != set(patterns) | {'schemaVersion'} or type(payload['schemaVersion']) is not int or payload['schemaVersion'] != 1:
        raise ValueError('invalid payload schema')
    for key, pattern in patterns.items():
        if not isinstance(payload[key], str) or not re.fullmatch(pattern, payload[key]):
            raise ValueError('invalid payload ' + key)
    return payload


def download(payload, archive):
    url = f'https://github.com/engity-com/bifroest/releases/download/{payload["tag"]}/{SOURCE}'
    subprocess.run(['curl', '--disable', '--fail', '--location', '--proto', '=https',
                    '--proto-redir', '=https', '--max-redirs', '5', '--max-time', '120',
                    '--max-filesize', '536870912', '--output', str(archive), url],
                   check=True, timeout=130)
    with archive.open('rb') as source:
        if hashlib.file_digest(source, 'sha256').hexdigest() != payload['sourceSHA256']:
            raise ValueError('archive digest mismatch')


def bundle_metadata(archive):
    result = {}
    for name, maximum in [('source-bundle.json', 64 * 1024 * 1024), (SPEC, 256 * 1024)]:
        with subprocess.Popen(['tar', '--zstd', '-xOf', str(archive), '--', name], stdout=subprocess.PIPE) as process:
            try:
                raw = process.stdout.read(maximum + 1)
                if len(raw) > maximum or process.wait(timeout=60):
                    raise ValueError(f'invalid {name}: read={len(raw)}, limit={maximum}')
                result[name] = raw
            finally:
                if process.poll() is None:
                    process.kill()
    return result


def render_spec(files, payload):
    snapshot = json_object(files['source-bundle.json'])
    if snapshot.get('version') != payload['tag'] or snapshot.get('revision') != payload['revision'] or snapshot.get('dirty') is not False:
        raise ValueError('snapshot identity mismatch')
    spec, count = re.subn(r'(?m)^%global upstream_version (?:@UPSTREAM_VERSION@|[0-9][A-Za-z0-9.-]*)$',
                          '%global upstream_version ' + payload['tag'][1:], files[SPEC].decode())
    if count != 1 or '@UPSTREAM_VERSION@' in spec:
        raise ValueError('expected one upstream version')
    return spec


def prepare(payload, output):
    identity(payload)
    output.mkdir(parents=True, exist_ok=True)
    names = [SOURCE, CHECKSUMS, 'bifroest.spec']
    if any(os.path.lexists(output / name) for name in names):
        raise ValueError('COPR sources already exist')
    with TemporaryDirectory(dir=output) as temporary:
        stage = Path(temporary)
        download(payload, stage / SOURCE)
        (stage / 'bifroest.spec').write_text(render_spec(bundle_metadata(stage / SOURCE), payload))
        (stage / CHECKSUMS).write_text(payload['sourceSHA256'] + '  ' + SOURCE + '\n')
        for name in names:
            (stage / name).rename(output / name)


def main():
    with open('hook_payload', 'rb') as source:
        raw = source.read(4097)
    if len(raw) > 4096:
        raise ValueError('payload exceeds size limit')
    prepare(json_object(raw), Path(os.getenv('COPR_RESULTDIR', '.')))


if __name__ == '__main__':
    main()
