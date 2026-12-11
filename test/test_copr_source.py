import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from contextlib import chdir


ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ROOT / 'contrib/packages/linux'
SCRIPT = PACKAGES / 'copr-source.py'
MODULE = importlib.util.spec_from_file_location('bifroest_copr_source', SCRIPT)
COPR = importlib.util.module_from_spec(MODULE)
MODULE.loader.exec_module(COPR)


class CoprSourceTest(TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.payload = {'schemaVersion': 1, 'tag': 'v1.2.3', 'revision': 'a' * 40, 'sourceSHA256': 'b' * 64}
        self.spec = (PACKAGES / 'bifroest.spec').read_bytes()
        self.snapshot = {
            'schemaVersion': 1, 'dirty': False, 'version': self.payload['tag'],
            'revision': self.payload['revision'], 'sourceDateEpoch': 1234567890,
            'variant': 'with-webui', 'parentSHA256': 'c' * 64,
            'files': [{'name': COPR.SPEC, 'size': len(self.spec), 'mode': 0o644,
                       'sha256': hashlib.sha256(self.spec).hexdigest()}],
        }

    def files(self):
        return {'source-bundle.json': json.dumps(self.snapshot).encode(), COPR.SPEC: self.spec}

    def test_standalone_script_fits_coprs_limit_without_a_code_loader(self):
        source = SCRIPT.read_bytes()
        self.assertLessEqual(len(source), 4096)
        self.assertEqual(source.decode('ascii'), source.decode('utf-8'))
        for token in ['COPR_WEBHOOK_URL', 'exec(', 'eval(', 'base64', 'raw.githubusercontent.com']:
            self.assertNotIn(token, source.decode())
        self.assertFalse((PACKAGES / 'copr-bootstrap.py').exists())
        self.assertFalse(hasattr(COPR, 'submit'))

    def test_identity_accepts_only_exact_release_tag_commit_and_digest(self):
        self.assertEqual(self.payload, COPR.identity(self.payload))
        for key, values in [
            ('schemaVersion', [True, 1.0, 2, '1']),
            ('tag', ['main', 'latest', '1.2.3', 'v01.2.3', 'v1.2.3;exit', 'v1.2.3\n', '../v1.2.3', None]),
            ('revision', ['', 'A' * 40, 'a' * 39, []]),
            ('sourceSHA256', ['', 'B' * 64, 'b' * 63, {}]),
        ]:
            for value in values:
                with self.subTest(key=key, value=value), patch.dict(self.payload, {key: value}):
                    with self.assertRaises(ValueError):
                        COPR.identity(self.payload)
        for tag in ['v0.0.0', 'v1.2.3-alpha1', 'v1.2.3-beta12']:
            COPR.identity(dict(self.payload, tag=tag))
        for key in self.payload:
            invalid = dict(self.payload)
            invalid.pop(key)
            with self.assertRaises(ValueError):
                COPR.identity(invalid)
        with self.assertRaises(ValueError):
            COPR.identity(dict(self.payload, url='https://untrusted.invalid'))

    def test_json_rejects_duplicate_fields_and_non_objects(self):
        for raw in ['{"tag":"v1.2.3","tag":"v9.9.9"}', '[]', 'null']:
            with self.assertRaises(ValueError):
                COPR.json_object(raw)

    def test_render_changes_only_version_in_template_and_older_static_specs(self):
        for tag in ['v1.2.3', 'v1.2.3-beta1']:
            for original in [self.spec, self.spec.replace(b'@UPSTREAM_VERSION@', b'1.0.0')]:
                with self.subTest(tag=tag, static=b'1.0.0' in original):
                    payload = dict(self.payload, tag=tag)
                    self.snapshot['version'] = tag
                    files = self.files()
                    files[COPR.SPEC] = original
                    expected = original.decode().replace('@UPSTREAM_VERSION@', tag[1:]).replace(
                        '%global upstream_version 1.0.0', '%global upstream_version ' + tag[1:])
                    self.assertEqual(expected, COPR.render_spec(files, payload))

    def test_render_rejects_wrong_snapshot_identity(self):
        for key, value in [('dirty', True), ('dirty', 0), ('version', 'v9.9.9'), ('revision', 'd' * 40)]:
            with self.subTest(key=key, value=value), patch.dict(self.snapshot, {key: value}):
                with self.assertRaises(ValueError):
                    COPR.render_spec(self.files(), self.payload)

    def test_render_rejects_missing_or_duplicate_version_definition(self):
        for original in [self.spec.replace(b'%global upstream_version', b'# removed version'),
                         self.spec + b'\n%global upstream_version 1.0.0\n']:
            files = self.files()
            files[COPR.SPEC] = original
            with self.assertRaisesRegex(ValueError, 'one upstream version'):
                COPR.render_spec(files, self.payload)

    def test_prepare_stages_archive_bound_checksum_and_spec(self):
        def download(payload, archive):
            self.assertEqual(self.payload, payload)
            archive.write_bytes(b'archive fixture')
        with patch.object(COPR, 'download', side_effect=download), \
                patch.object(COPR, 'bundle_metadata', return_value=self.files()):
            COPR.prepare(self.payload, self.root / 'results')
        result = self.root / 'results'
        self.assertEqual([COPR.CHECKSUMS, COPR.SOURCE, 'bifroest.spec'], sorted(p.name for p in result.iterdir()))
        self.assertEqual(b'archive fixture', (result / COPR.SOURCE).read_bytes())
        self.assertEqual(self.payload['sourceSHA256'] + '  ' + COPR.SOURCE + '\n',
                         (result / COPR.CHECKSUMS).read_text())
        self.assertIn('%global upstream_version 1.2.3\n', (result / 'bifroest.spec').read_text())

    def test_prepare_never_overwrites_existing_files_or_dangling_symlinks(self):
        for name in [COPR.SOURCE, COPR.CHECKSUMS, 'bifroest.spec']:
            for symlink in [False, True]:
                target = self.root / name
                if symlink:
                    target.symlink_to(self.root / 'missing')
                else:
                    target.write_bytes(b'keep me')
                with patch.object(COPR, 'download') as download:
                    with self.assertRaisesRegex(ValueError, 'already exist'):
                        COPR.prepare(self.payload, self.root)
                    download.assert_not_called()
                if not symlink:
                    self.assertEqual(b'keep me', target.read_bytes())
                target.unlink()

    def test_wrong_archive_is_never_read_or_executed_and_leaves_no_sources(self):
        def changed(args, **kwargs):
            Path(args[args.index('--output') + 1]).write_bytes(b'changed archive')
        with patch.object(COPR.subprocess, 'run', side_effect=changed), \
                patch.object(COPR, 'bundle_metadata') as metadata:
            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                COPR.prepare(self.payload, self.root)
            metadata.assert_not_called()
        self.assertEqual([], list(self.root.iterdir()))

    def test_download_uses_fixed_url_https_only_bounded_curl_and_verifies_bytes(self):
        raw = b'archive fixture'
        self.payload['sourceSHA256'] = hashlib.sha256(raw).hexdigest()
        def download(args, **kwargs):
            Path(args[args.index('--output') + 1]).write_bytes(raw)
        with patch.object(COPR.subprocess, 'run', side_effect=download) as run:
            archive = self.root / COPR.SOURCE
            COPR.download(self.payload, archive)
        args = run.call_args.args[0]
        self.assertEqual('curl', args[0])
        self.assertEqual('--disable', args[1], 'ignore local curl configuration')
        self.assertEqual('https://github.com/engity-com/bifroest/releases/download/v1.2.3/' + COPR.SOURCE, args[-1])
        for option, value in [('--proto', '=https'), ('--proto-redir', '=https'),
                              ('--max-redirs', '5'), ('--max-filesize', '536870912'), ('--max-time', '120')]:
            self.assertEqual(value, args[args.index(option) + 1])
        self.assertTrue(run.call_args.kwargs['check'])
        self.assertEqual(130, run.call_args.kwargs['timeout'])
        self.assertNotIn('shell', run.call_args.kwargs)
        self.assertEqual(raw, archive.read_bytes())

    def test_download_failure_stops_before_reading_archive(self):
        with patch.object(COPR.subprocess, 'run', side_effect=subprocess.CalledProcessError(22, 'curl')), \
                patch.object(COPR, 'bundle_metadata') as metadata:
            with self.assertRaises(subprocess.CalledProcessError):
                COPR.prepare(self.payload, self.root)
            metadata.assert_not_called()
        self.assertEqual([], list(self.root.iterdir()))

    def test_prepare_with_real_verified_archive_changes_only_the_separate_spec(self):
        if not shutil.which('zstd') or not shutil.which('tar'):
            self.skipTest('tar and zstd are required for the archive fixture')
        tar = self.root / 'input.tar'
        with tarfile.open(tar, 'w') as archive:
            for name, raw in self.files().items():
                info = tarfile.TarInfo(name)
                info.size = len(raw)
                archive.addfile(info, io.BytesIO(raw))
        compressed = subprocess.check_output(['zstd', '-q', '-c', str(tar)])
        self.payload['sourceSHA256'] = hashlib.sha256(compressed).hexdigest()
        def download(args, **kwargs):
            Path(args[args.index('--output') + 1]).write_bytes(compressed)
        with patch.object(COPR.subprocess, 'run', side_effect=download):
            COPR.prepare(self.payload, self.root / 'results')
        result = self.root / 'results'
        self.assertEqual(compressed, (result / COPR.SOURCE).read_bytes())
        self.assertEqual(self.files(), COPR.bundle_metadata(result / COPR.SOURCE))
        self.assertEqual(self.spec.decode().replace('@UPSTREAM_VERSION@', '1.2.3'),
                         (result / 'bifroest.spec').read_text())

    def test_prepare_accepts_verified_manifest_with_the_size_of_v1_1_3(self):
        if not shutil.which('zstd') or not shutil.which('tar'):
            self.skipTest('tar and zstd are required for the archive fixture')
        files = self.files()
        # v1.1.3's valid inventory exceeded the old 16 MiB limit by 5,328 bytes.
        # JSON whitespace keeps the fixture cheap to compress and parse.
        size = 16 * 1024 * 1024 + 5328
        files['source-bundle.json'] += b'\n' * (size - len(files['source-bundle.json']))
        tar = self.root / 'input.tar'
        with tarfile.open(tar, 'w') as archive:
            for name, raw in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(raw)
                archive.addfile(info, io.BytesIO(raw))
        compressed = subprocess.check_output(['zstd', '-q', '-c', str(tar)])
        self.payload['sourceSHA256'] = hashlib.sha256(compressed).hexdigest()

        def download(args, **kwargs):
            Path(args[args.index('--output') + 1]).write_bytes(compressed)

        with patch.object(COPR.subprocess, 'run', side_effect=download):
            COPR.prepare(self.payload, self.root / 'results')
        result = self.root / 'results'
        self.assertEqual(compressed, (result / COPR.SOURCE).read_bytes())
        self.assertEqual(files, COPR.bundle_metadata(result / COPR.SOURCE))
        self.assertEqual(self.spec.decode().replace('@UPSTREAM_VERSION@', '1.2.3'),
                         (result / 'bifroest.spec').read_text())
        self.assertFalse((result / 'contrib').exists())

    def test_real_tar_zstd_reader_never_extracts_and_rejects_bad_metadata(self):
        if not shutil.which('zstd') or not shutil.which('tar'):
            self.skipTest('tar and zstd are required for the archive fixture')
        for bad in ['none', 'duplicate', 'symlink', 'missing', 'oversized',
                    'oversized_manifest', 'truncated']:
            with self.subTest(member=bad):
                tar = self.root / 'source.tar'
                with tarfile.open(tar, 'w') as archive:
                    for name, raw in self.files().items():
                        if bad == 'missing' and name == COPR.SPEC:
                            continue
                        info = tarfile.TarInfo(name)
                        if bad == 'symlink' and name == COPR.SPEC:
                            info.type, info.linkname = tarfile.SYMTYPE, '/outside'
                            archive.addfile(info)
                        else:
                            if bad == 'oversized' and name == COPR.SPEC:
                                raw = b'x' * (256 * 1024 + 1)
                            if bad == 'oversized_manifest' and name == 'source-bundle.json':
                                raw = b' ' * (64 * 1024 * 1024 + 1)
                            info.size = len(raw)
                            archive.addfile(info, io.BytesIO(raw))
                            if bad == 'duplicate' and name == COPR.SPEC:
                                archive.addfile(info, io.BytesIO(raw))
                compressed = subprocess.check_output(['zstd', '-q', '-c', str(tar)])
                bundle = self.root / 'source.tzst'
                bundle.write_bytes(compressed[:-16] if bad == 'truncated' else compressed)
                if bad == 'none':
                    self.assertEqual(self.files(), COPR.bundle_metadata(bundle))
                else:
                    with self.assertRaises(ValueError) as error:
                        COPR.render_spec(COPR.bundle_metadata(bundle), self.payload)
                    if bad in ('oversized', 'oversized_manifest'):
                        name, limit = (COPR.SPEC, 256 * 1024) if bad == 'oversized' else (
                            'source-bundle.json', 64 * 1024 * 1024)
                        self.assertIn(name, str(error.exception))
                        self.assertIn('read=' + str(limit + 1), str(error.exception))
                        self.assertIn('limit=' + str(limit), str(error.exception))
                self.assertFalse((self.root / 'contrib').exists())

    def test_copr_protocol_reads_bounded_hook_payload_and_resultdir(self):
        payload = self.root / 'hook_payload'
        payload.write_text(json.dumps(self.payload))
        with chdir(self.root), patch.dict(os.environ, {'COPR_RESULTDIR': str(self.root / 'results')}), \
                patch.object(COPR, 'prepare') as prepare:
            COPR.main()
        prepare.assert_called_once_with(self.payload, self.root / 'results')
        payload.write_bytes(b' ' * 4097)
        with chdir(self.root), self.assertRaisesRegex(ValueError, 'size limit'), \
                patch.object(COPR, 'prepare') as prepare:
            COPR.main()
        prepare.assert_not_called()
