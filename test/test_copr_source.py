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
from contextlib import chdir, redirect_stderr


ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ROOT / 'contrib/packages/linux'
MODULE = importlib.util.spec_from_file_location('bifroest_copr_source', PACKAGES / 'copr-source.py')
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
        self.manifest = {
            'schemaVersion': 2, 'project': COPR.PROJECT, 'version': self.payload['tag'],
            'revision': self.payload['revision'], 'manifestAsset': COPR.MANIFEST,
            'checksumAsset': COPR.CHECKSUMS, 'sourceWithWebUIBundle': COPR.SOURCE,
            'assets': [{'name': COPR.SOURCE, 'digest': 'sha256:' + self.payload['sourceSHA256'],
                        'mediaType': 'application/tar+zstd'}],
        }

    def files(self):
        return {'source-bundle.json': json.dumps(self.snapshot).encode(), COPR.SPEC: self.spec}

    def metadata_download(self, tag, name, maximum, output=None):
        self.assertEqual(self.payload['tag'], tag)
        raw = json.dumps(self.manifest).encode()
        checksums = (hashlib.sha256(raw).hexdigest() + '  ' + COPR.MANIFEST + '\n' +
                     self.payload['sourceSHA256'] + '  ' + COPR.SOURCE + '\n').encode()
        self.assertIsNone(output)
        return {COPR.MANIFEST: raw, COPR.CHECKSUMS: checksums}[name]

    def test_identity_accepts_only_exact_release_tag_commit_and_digest(self):
        self.assertEqual(self.payload, COPR.identity(self.payload))
        for key, values in [
            ('schemaVersion', [True, 1.0, 2, '1']),
            ('tag', ['main', 'latest', '1.2.3', 'v01.2.3', 'v1.2.3;exit', 'v1.2.3\n', '../v1.2.3', None]),
            ('revision', ['', 'A' * 40, 'a' * 39, []]),
            ('sourceSHA256', ['', 'B' * 64, 'b' * 63, {}]),
        ]:
            for value in values:
                with self.subTest(key=key, value=value):
                    with patch.dict(self.payload, {key: value}):
                        with self.assertRaises(ValueError):
                            COPR.identity(self.payload)
        for tag in ['v0.0.0', 'v1.2.3-alpha1', 'v1.2.3-beta12']:
            with patch.dict(self.payload, {'tag': tag}):
                COPR.identity(self.payload)
        for key in ['revision', 'sourceSHA256']:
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

    def test_release_metadata_binds_manifest_inventory_and_checksums(self):
        with patch.object(COPR, 'download', side_effect=self.metadata_download) as download:
            checksums = COPR.release_metadata(self.payload)
        self.assertIn(self.payload['sourceSHA256'].encode(), checksums)
        self.assertEqual([COPR.MANIFEST, COPR.CHECKSUMS], [call.args[1] for call in download.call_args_list])

    def test_rejects_wrong_release_metadata_before_source_download(self):
        for key, value in [('project', 'other/project'), ('version', 'v9.9.9'), ('revision', 'd' * 40),
                           ('sourceWithWebUIBundle', '../archive.tzst'), ('schemaVersion', 1),
                           ('checksumAsset', 'foreign.txt')]:
            with self.subTest(key=key), patch.dict(self.manifest, {key: value}), \
                    patch.object(COPR, 'download', side_effect=self.metadata_download):
                with self.assertRaises(ValueError):
                    COPR.release_metadata(self.payload)
        for assets in [[], self.manifest['assets'] * 2,
                       [dict(self.manifest['assets'][0], digest='sha256:' + 'd' * 64)],
                       [dict(self.manifest['assets'][0], mediaType='application/zip')], [None]]:
            with self.subTest(assets=assets), patch.dict(self.manifest, {'assets': assets}), \
                    patch.object(COPR, 'download', side_effect=self.metadata_download):
                with self.assertRaises(ValueError):
                    COPR.release_metadata(self.payload)

    def test_checksum_rejects_mismatch_duplicate_and_unsafe_entries(self):
        line = self.payload['sourceSHA256'] + '  ' + COPR.SOURCE + '\n'
        COPR.checksum(line.encode(), COPR.SOURCE, self.payload['sourceSHA256'])
        for raw in ['', line * 2, line.replace('b', 'd', 1), line.replace('  ', ' '),
                    line + 'c' * 64 + '  ../other\n']:
            with self.assertRaises(ValueError):
                COPR.checksum(raw.encode(), COPR.SOURCE, self.payload['sourceSHA256'])
        with patch.object(COPR, 'download', side_effect=[json.dumps(self.manifest).encode(), line.encode()]):
            with self.assertRaises(ValueError):
                COPR.release_metadata(self.payload)

    def test_render_changes_only_version_in_verified_template_and_older_static_specs(self):
        for tag in ['v1.2.3', 'v1.2.3-beta1']:
            for original in [self.spec, self.spec.replace(b'@UPSTREAM_VERSION@', b'1.0.0')]:
                with self.subTest(tag=tag, static=b'1.0.0' in original):
                    payload = dict(self.payload, tag=tag)
                    self.snapshot['version'] = tag
                    self.snapshot['files'][0].update(size=len(original), sha256=hashlib.sha256(original).hexdigest())
                    files = self.files()
                    files[COPR.SPEC] = original
                    rendered = COPR.render_spec(files, payload)
                    expected = original.decode().replace('@UPSTREAM_VERSION@', tag[1:]).replace(
                        '%global upstream_version 1.0.0', '%global upstream_version ' + tag[1:])
                    self.assertEqual(expected, rendered)
                    self.assertNotIn('@UPSTREAM_VERSION@', rendered)
                    self.assertIn('Source0:', rendered)
                    self.assertIn('/releases/download/%{upstream_tag}/' + COPR.SOURCE, rendered)

    def test_render_rejects_source_identity_or_spec_inventory_tampering(self):
        for key, value in [('dirty', True), ('schemaVersion', True), ('variant', ''), ('version', 'v9.9.9'),
                           ('revision', 'd' * 40), ('parentSHA256', ''), ('sourceDateEpoch', -1)]:
            with self.subTest(key=key), patch.dict(self.snapshot, {key: value}):
                with self.assertRaises(ValueError):
                    COPR.render_spec(self.files(), self.payload)
        for key, value in [('sha256', 'd' * 64), ('size', 0), ('mode', 0o755)]:
            with self.subTest(key=key), patch.dict(self.snapshot['files'][0], {key: value}):
                with self.assertRaises(ValueError):
                    COPR.render_spec(self.files(), self.payload)
        files = self.files()
        files[COPR.SPEC] += b'\n# changed'
        with self.assertRaises(ValueError):
            COPR.render_spec(files, self.payload)
        self.snapshot['files'] *= 2
        with self.assertRaises(ValueError):
            COPR.render_spec(self.files(), self.payload)

    def test_render_rejects_missing_or_duplicate_version_definition(self):
        for original in [self.spec.replace(b'%global upstream_version', b'# removed version'),
                         self.spec + b'\n%global upstream_version 1.0.0\n']:
            self.spec = original
            self.snapshot['files'][0].update(size=len(original), sha256=hashlib.sha256(original).hexdigest())
            with self.assertRaisesRegex(ValueError, 'exactly one'):
                COPR.render_spec(self.files(), self.payload)

    def test_prepare_stages_only_verified_inputs_and_generated_spec(self):
        def download(tag, name, maximum, output=None):
            output.write_bytes(b'archive fixture')
            return self.payload['sourceSHA256']
        with patch.object(COPR, 'release_metadata', return_value=b'checksums'), \
                patch.object(COPR, 'download', side_effect=download), \
                patch.object(COPR, 'bundle_metadata', return_value=self.files()):
            COPR.prepare(self.payload, self.root / 'results')
        result = self.root / 'results'
        self.assertEqual([COPR.CHECKSUMS, COPR.SOURCE, 'bifroest.spec'], sorted(p.name for p in result.iterdir()))
        self.assertEqual(b'archive fixture', (result / COPR.SOURCE).read_bytes())
        self.assertEqual(b'checksums', (result / COPR.CHECKSUMS).read_bytes())
        self.assertIn('%global upstream_version 1.2.3\n', (result / 'bifroest.spec').read_text())

    def test_prepare_never_overwrites_existing_sources(self):
        for name in [COPR.SOURCE, COPR.CHECKSUMS, 'bifroest.spec']:
            target = self.root / name
            target.write_bytes(b'keep me')
            with patch.object(COPR, 'release_metadata') as metadata:
                with self.assertRaisesRegex(ValueError, 'overwrite'):
                    COPR.prepare(self.payload, self.root)
                metadata.assert_not_called()
            self.assertEqual(b'keep me', target.read_bytes())
            target.unlink()

    def test_prepare_does_not_read_or_execute_a_changed_archive(self):
        def changed(tag, name, maximum, output=None):
            output.write_bytes(b'changed archive')
            return 'd' * 64
        with patch.object(COPR, 'release_metadata', return_value=b'checksums'), \
                patch.object(COPR, 'download', side_effect=changed), \
                patch.object(COPR, 'bundle_metadata') as bundle:
            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                COPR.prepare(self.payload, self.root)
            bundle.assert_not_called()
        self.assertEqual([], list(self.root.iterdir()))

    def test_bundle_reader_handles_real_zstd_without_extracting_files(self):
        if not shutil.which('zstd'):
            self.skipTest('zstd is required for the streaming archive fixture')
        for bad in ['none', 'duplicate', 'symlink', 'missing', 'oversized']:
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
                            info.size = len(raw)
                            archive.addfile(info, io.BytesIO(raw))
                            if bad == 'duplicate' and name == COPR.SPEC:
                                archive.addfile(info, io.BytesIO(raw))
                compressed = subprocess.check_output(['zstd', '-q', '-c', str(tar)])
                bundle = self.root / 'source.tzst'
                bundle.write_bytes(compressed)
                if bad == 'none':
                    self.assertEqual(self.files(), COPR.bundle_metadata(bundle))
                else:
                    with self.assertRaises(ValueError):
                        COPR.bundle_metadata(bundle)
                self.assertFalse((self.root / 'contrib').exists())

    def test_download_redirects_remain_on_https_github_asset_hosts(self):
        handler = COPR.DownloadRedirect()
        request = COPR.urllib.request.Request('https://github.com/' + COPR.PROJECT)
        for url in ['http://github.com/file', 'https://evil.invalid/file',
                    'https://user@github.com/file', 'https://github.com:123/file']:
            with self.assertRaises(ValueError):
                handler.redirect_request(request, None, 302, '', {}, url)
        result = handler.redirect_request(request, None, 302, '', {},
                                          'https://release-assets.githubusercontent.com/file')
        self.assertEqual('https://release-assets.githubusercontent.com/file', result.full_url)

    def test_download_streams_and_hashes_only_fixed_release_asset_urls(self):
        raw = b'archive fixture'
        with patch.object(COPR.urllib.request, 'build_opener') as opener:
            response = io.BytesIO(raw)
            response.status = 200
            opener.return_value.open.return_value = response
            output = self.root / COPR.SOURCE
            digest = COPR.download(self.payload['tag'], COPR.SOURCE, len(raw), output)
            request = opener.return_value.open.call_args.args[0]
            self.assertEqual('https://github.com/engity-com/bifroest/releases/download/v1.2.3/' + COPR.SOURCE,
                             request.full_url)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
            self.assertEqual(raw, output.read_bytes())
            opener.return_value.open.assert_called_once()

    def test_download_rejects_oversized_metadata_or_archive(self):
        for output in [None, self.root / 'archive']:
            with self.subTest(archive=output is not None), \
                    patch.object(COPR.urllib.request, 'build_opener') as opener:
                response = io.BytesIO(b'too large')
                response.status = 200
                opener.return_value.open.return_value = response
                with self.assertRaisesRegex(ValueError, 'size limit'):
                    COPR.download(self.payload['tag'], COPR.SOURCE, 3, output)

    def test_cli_default_reads_copr_payload_and_resultdir(self):
        payload = self.root / 'hook_payload'
        payload.write_text(json.dumps(self.payload))
        with patch.object(COPR, 'prepare') as prepare:
            COPR.main(['--payload', str(payload), '--resultdir', str(self.root / 'results')])
        prepare.assert_called_once_with(self.payload, self.root / 'results')
        with chdir(self.root), patch.dict(os.environ, {'COPR_RESULTDIR': str(self.root / 'results')}), \
                patch.object(COPR, 'prepare') as prepare:
            COPR.main([])
        prepare.assert_called_once_with(self.payload, self.root / 'results')
        payload.write_bytes(b' ' * 4097)
        with self.assertRaisesRegex(ValueError, 'size limit'), patch.object(COPR, 'prepare') as prepare:
            COPR.main(['--payload', str(payload)])
        prepare.assert_not_called()

    def test_source_script_has_no_submission_command_or_webhook_secret(self):
        source = (PACKAGES / 'copr-source.py').read_text()
        self.assertNotIn('COPR_WEBHOOK_URL', source)
        self.assertFalse(hasattr(COPR, 'submit'))
        with self.assertRaises(SystemExit), patch.object(COPR, 'prepare') as prepare, redirect_stderr(io.StringIO()):
            COPR.main(['submit'])
        prepare.assert_not_called()
