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


ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ROOT / 'contrib/packages/linux'
SPEC = importlib.util.spec_from_file_location('bifroest_copr_local', PACKAGES / 'copr-local.py')
LOCAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LOCAL)


class CoprLocalTest(TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.spec = (PACKAGES / 'bifroest.spec').read_text()
        self.revision = 'a' * 40
        self.artifact = {
            'id': 42, 'name': LOCAL.SOURCE, 'expired': False,
            'size_in_bytes': 123, 'digest': 'sha256:' + 'b' * 64,
            'workflow_run': {'id': 123, 'head_sha': self.revision},
        }
        self.snapshot = {
            'schemaVersion': 1, 'dirty': False, 'version': 'pr-815',
            'revision': 'c' * 40, 'sourceDateEpoch': 1234567890,
            'variant': 'with-webui', 'parentSHA256': 'd' * 64,
        }
        self.tracked_sources = {
            LOCAL.SPEC: self.spec.encode(),
            'go.mod': b'module fixture.test/source\n',
            'cmd/source-bundle/templates/build.sh': b'#!/bin/sh\nexit 1\n',
            'cmd/source-bundle/templates/build.ps1': b'exit 1\n',
            'cmd/source-bundle/templates/build.cmd': b'exit /b 1\n',
            'main.go': b'package main\n',
        }

    def bundle(self, *, changed=None, extra=None, metadata=None, symlink=None, ui_change=None):
        if not shutil.which('zstd'):
            self.skipTest('zstd required for the streaming archive fixture')
        files = dict(self.tracked_sources)
        files.update({
            'build.sh': files['cmd/source-bundle/templates/build.sh'],
            'build.ps1': files['cmd/source-bundle/templates/build.ps1'],
            'build.cmd': files['cmd/source-bundle/templates/build.cmd'],
            'vendor/modules.txt': b'# offline application sources\n',
            'offline/tools/go-licenses/vendor/modules.txt': b'# offline tool sources\n',
            'pkg/webui/assets/index.html': b'prepared UI\n',
        })
        def ui_file(name, raw):
            return {'name': name, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
        ui = {
            'schema': 'bifroest-browser-ui-v1', 'revision': self.snapshot['revision'], 'dirty': False,
            'inputs': [ui_file('go.mod', files['go.mod'])],
            'assets': [ui_file('index.html', files['pkg/webui/assets/index.html'])],
        }
        if ui_change:
            ui_change(ui)
        files['offline/webui-build.json'] = json.dumps(ui).encode()
        files.update(extra or {})
        self.snapshot['files'] = [
            {'name': name, 'size': len(raw), 'mode': 0o755 if name == 'build.sh' else 0o644,
             'sha256': hashlib.sha256(raw).hexdigest()}
            for name, raw in sorted(files.items())
        ]
        if metadata:
            metadata(self.snapshot)
        tracked = {name: (0o644, hashlib.sha1(f'blob {len(raw)}\0'.encode() + raw,
                                             usedforsecurity=False).hexdigest())
                   for name, raw in self.tracked_sources.items()}
        files.update(changed or {})
        raw_tar = io.BytesIO()
        with tarfile.open(fileobj=raw_tar, mode='w') as archive:
            for name, raw in [('source-bundle.json', json.dumps(self.snapshot).encode()), *sorted(files.items())]:
                member = tarfile.TarInfo(name)
                member.mode = 0o755 if name == 'build.sh' else 0o644
                member.size = len(raw)
                if name == symlink:
                    member.type, member.linkname, member.size = tarfile.SYMTYPE, '/outside', 0
                    archive.addfile(member)
                else:
                    archive.addfile(member, io.BytesIO(raw))
        filename = self.root / LOCAL.SOURCE
        filename.write_bytes(subprocess.check_output(['zstd', '-q', '-c'], input=raw_tar.getvalue()))
        return filename, tracked

    def test_stream_verifies_every_member_without_extracting_or_executing(self):
        filename, tracked = self.bundle()
        snapshot, spec = LOCAL.verify_archive(filename, tracked)
        self.assertEqual(self.snapshot, snapshot)
        self.assertEqual(self.spec, spec)
        self.assertEqual([filename], list(self.root.iterdir()))
        self.assertNotEqual(self.revision, snapshot['revision'],
                            'CI merge revision is retained, not relabeled as the PR head')

    def test_rejects_changed_git_sources_even_with_a_recomputed_archive_inventory(self):
        self.tracked_sources['main.go'] = b'package compromised\n'
        filename, tracked = self.bundle()
        original = b'package main\n'
        tracked['main.go'] = (0o644, hashlib.sha1(f'blob {len(original)}\0'.encode() + original,
                                                 usedforsecurity=False).hexdigest())
        with self.assertRaisesRegex(ValueError, 'checked-out Git tree'):
            LOCAL.verify_archive(filename, tracked)

    def test_rejects_changed_payload_links_extra_code_and_truncation(self):
        for case in ('changed', 'link', 'extra', 'truncated'):
            with self.subTest(case=case):
                filename, tracked = self.bundle(
                    changed={'main.go': b'changed bytes\n'} if case == 'changed' else None,
                    symlink='main.go' if case == 'link' else None,
                    extra={'injected.go': b'package main\n'} if case == 'extra' else None)
                if case == 'truncated':
                    filename.write_bytes(filename.read_bytes()[:-12])
                with self.assertRaises((ValueError, tarfile.TarError, EOFError)):
                    LOCAL.verify_archive(filename, tracked)

    def test_rejects_dirty_wrong_variant_bad_version_missing_sources_and_ui_identity(self):
        for key, value in [('dirty', True), ('dirty', 0), ('variant', ''), ('version', 'pr815\n%evil'),
                           ('revision', 'bad'), ('parentSHA256', 'bad')]:
            with self.subTest(key=key):
                filename, tracked = self.bundle(metadata=lambda snapshot: snapshot.update({key: value}))
                with self.assertRaises(ValueError):
                    LOCAL.verify_archive(filename, tracked)
                self.snapshot.update(dirty=False, variant='with-webui', version='pr-815',
                                     revision='c' * 40, parentSHA256='d' * 64)
        filename, tracked = self.bundle()
        tracked['missing.go'] = (0o644, 'a' * 40)
        with self.assertRaisesRegex(ValueError, 'omits'):
            LOCAL.verify_archive(filename, tracked)
        filename, tracked = self.bundle(metadata=lambda snapshot: snapshot.update(revision='e' * 40))
        with self.assertRaisesRegex(ValueError, 'WebUI revision'):
            LOCAL.verify_archive(filename, tracked)

    def test_webui_inputs_and_build_entry_points_must_match_the_inventory(self):
        for name in ('go.mod', 'build.sh'):
            with self.subTest(name=name):
                if name == 'go.mod':
                    self.tracked_sources[name] = b'changed go module\n'
                    # The UI still claims the previous dependency input.
                    def metadata(snapshot):
                        entry = next(item for item in snapshot['files'] if item['name'] == name)
                        entry['sha256'] = hashlib.sha256(b'other').hexdigest()
                    filename, tracked = self.bundle(metadata=metadata)
                else:
                    filename, tracked = self.bundle(extra={name: b'changed wrapper\n'})
                with self.assertRaises(ValueError):
                    LOCAL.verify_archive(filename, tracked)
        filename, tracked = self.bundle(ui_change=lambda ui: ui['inputs'][0].update(sha256='e' * 64))
        with self.assertRaisesRegex(ValueError, 'WebUI input/asset'):
            LOCAL.verify_archive(filename, tracked)

    def test_local_spec_marks_packages_and_only_changes_local_identity_and_entry_options(self):
        rendered = LOCAL.local_spec(self.spec, self.snapshot)
        self.assertIn('%global upstream_version 0.0.0\n', rendered)
        self.assertIn('%global upstream_tag pr-815\n', rendered)
        self.assertIn('Release:        0.local.1234567890.cccccccccccc%{?dist}\n', rendered)
        self.assertIn('Source0:        ' + LOCAL.SOURCE + '\n', rendered)
        for section in ('build', 'check'):
            self.assertIn('copr-build.py ' + section + ' --local \\\n', rendered)
        self.assertEqual(2, rendered.count('--pam-family "%{bifroest_pam_family}"'))
        for line in self.spec.splitlines():
            if line.startswith(('BuildRequires:', 'Requires:', 'ExclusiveArch:', '%post', '%preun', '%files')):
                self.assertIn(line + '\n', rendered)
        self.assertNotIn('--nocheck', rendered)
        self.assertNotIn('releases/download/', rendered)
        with self.assertRaisesRegex(ValueError, 'Spec template'):
            LOCAL.local_spec(self.spec + '\n%global upstream_version @UPSTREAM_VERSION@\n', self.snapshot)

    def test_ci_selection_is_exact_and_get_only(self):
        runs = {'workflow_runs': [{'id': 123, 'head_sha': self.revision},
                                  {'id': 999, 'head_sha': 'f' * 40}]}
        with patch.object(LOCAL, 'api', side_effect=[runs, {'artifacts': [self.artifact]}]) as api:
            self.assertEqual((123, self.artifact), LOCAL.ci_artifact(self.revision))
        self.assertIn('head_sha=' + self.revision, api.call_args_list[0].args[0])
        self.assertEqual(['gh', 'api', '--hostname', 'github.com', '--method', 'GET',
                          'repos/engity-com/bifroest/actions/artifacts/42/zip'],
                         LOCAL.gh_args('actions/artifacts/42/zip'))

    def test_missing_expired_or_unbound_artifacts_fail_without_build_submission(self):
        runs = {'workflow_runs': [{'id': 123, 'head_sha': self.revision}]}
        for change in ({'expired': True}, {'digest': None}, {'size_in_bytes': LOCAL.MAX_ARCHIVE + 1},
                       {'workflow_run': {'head_sha': 'f' * 40, 'id': 123}}):
            with self.subTest(change=change), patch.object(
                    LOCAL, 'api', side_effect=[runs, {'artifacts': [dict(self.artifact, **change)]}]):
                with self.assertRaises(ValueError):
                    LOCAL.ci_artifact(self.revision)
        with patch.object(LOCAL, 'api', side_effect=[runs, {'artifacts': []}]):
            with self.assertRaisesRegex(ValueError, 'not available'):
                LOCAL.ci_artifact(self.revision)

    def test_download_digest_is_checked_before_reading_any_archive(self):
        data = b'not actually an archive'
        artifact = dict(self.artifact, size_in_bytes=len(data))
        process = subprocess.CompletedProcess('fixture', 0)
        process.stdout = io.BytesIO(data)
        process.wait = lambda **kwargs: 0
        process.poll = lambda: 0
        process.kill = lambda: None
        with patch.object(LOCAL.subprocess, 'Popen', return_value=process):
            with self.assertRaisesRegex(ValueError, 'SHA256 mismatch'):
                LOCAL.download(artifact, self.root / 'bad-download')
        artifact['digest'] = 'sha256:' + hashlib.sha256(data).hexdigest()
        process.stdout = io.BytesIO(data)
        with patch.object(LOCAL.subprocess, 'Popen', return_value=process):
            self.assertEqual(artifact['digest'][7:], LOCAL.download(artifact, self.root / 'good-download'))

    def test_prepare_preserves_archive_and_uses_an_owned_offline_mock_root(self):
        filename, tracked = self.bundle()
        digest = hashlib.sha256(filename.read_bytes()).hexdigest()
        def download(artifact, output):
            shutil.copyfile(filename, output)
            return digest
        with patch.object(LOCAL, 'checkout', return_value=(self.revision, tracked)), \
                patch.object(LOCAL, 'ci_artifact', return_value=(123, self.artifact)), \
                patch.object(LOCAL, 'download', side_effect=download):
            output = LOCAL.prepare(self.root, 'alma+epel-9-x86_64', self.root / 'output')
        self.assertEqual(filename.read_bytes(), (output / 'SOURCES' / LOCAL.SOURCE).read_bytes())
        config = (output / 'mock.cfg').read_text()
        self.assertIn("include('/etc/mock/alma+epel-9-x86_64.cfg')", config)
        self.assertIn("'bifroest-local-" + output.name + "'", config)
        self.assertIn("config_opts['rpmbuild_networking'] = False", config)
        self.assertNotIn('enable-network', config)
        metadata = json.loads((output / 'local-build.json').read_text())
        self.assertEqual('c' * 40, metadata['sourceRevision'])
        self.assertEqual(self.revision, metadata['checkoutRevision'])
        self.assertEqual(digest, metadata['sourceSHA256'])

    def test_build_only_produces_srpm_and_rpm_and_does_not_pass_github_secrets(self):
        (self.root / 'srpm-result').mkdir()
        (self.root / 'srpm-result/fixture.src.rpm').touch()
        with patch.object(LOCAL.subprocess, 'run') as run, \
                patch.dict(os.environ, {'GH_TOKEN': 'secret', 'GITHUB_TOKEN': 'secret',
                                        'MISE_GITHUB_TOKEN': 'secret'}):
            LOCAL.build(self.root)
        self.assertEqual(2, run.call_count)
        self.assertIn('--buildsrpm', run.call_args_list[0].args[0])
        self.assertIn('--rebuild', run.call_args_list[1].args[0])
        for call in run.call_args_list:
            self.assertEqual('mock', call.args[0][0])
            self.assertNotIn('--enable-network', call.args[0])
            self.assertNotIn('--no-check', call.args[0])
            self.assertFalse(any(name in call.kwargs['env'] for name in
                                 ('GH_TOKEN', 'GITHUB_TOKEN', 'MISE_GITHUB_TOKEN')))

    def test_checkout_is_bound_to_commit_blobs_and_refuses_uncommitted_sources(self):
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        (self.root / 'main.go').write_bytes(b'package main\n')
        subprocess.run(['git', '-C', str(self.root), 'add', 'main.go'], check=True)
        subprocess.run(['git', '-C', str(self.root), '-c', 'user.name=Fixture',
                        '-c', 'user.email=fixture@example.invalid', '-c', 'core.hooksPath=/dev/null',
                        '-c', 'commit.gpgSign=false',
                        'commit', '-qm', 'Fixture'], check=True)
        revision, files = LOCAL.checkout(self.root)
        self.assertRegex(revision, '^[0-9a-f]{40}$')
        self.assertEqual({'main.go'}, set(files))
        (self.root / 'main.go').write_bytes(b'changed\n')
        with self.assertRaisesRegex(ValueError, 'clean checkout'):
            LOCAL.checkout(self.root)

    def test_native_target_only_and_no_hidden_full_build_during_preparation(self):
        with patch.object(LOCAL.platform, 'machine', return_value='x86_64'):
            self.assertEqual('alma+epel-9-x86_64', LOCAL.native_chroot('alma+epel-9-x86_64'))
            for name in ('alma+epel-9-aarch64', '../other', 'fedora-45-x86_64'):
                with self.assertRaises(ValueError):
                    LOCAL.native_chroot(name)
        with patch.object(LOCAL.platform, 'system', return_value='Linux'), \
                patch.object(LOCAL.platform, 'machine', return_value='x86_64'), \
                patch.object(LOCAL.shutil, 'which', return_value='/fixture/tool'), \
                patch.object(LOCAL, 'prepare', return_value=self.root), \
                patch.object(LOCAL, 'build') as build, \
                patch('sys.argv', ['copr-local.py', '--prepare-only']):
            LOCAL.main()
            build.assert_not_called()

    def test_native_target_matrix_is_explicit_and_never_emulates_other_architectures(self):
        families = {
            'almalinux-9': ('x86_64', 'aarch64', 'ppc64le', 's390x'),
            'alma+epel-9': ('x86_64', 'aarch64', 'ppc64le', 's390x'),
            'amazonlinux-2023': ('x86_64', 'aarch64'),
            'amazonlinux-2027': ('x86_64', 'aarch64'),
            'opensuse-leap-16.0': ('x86_64', 'aarch64', 'ppc64le', 's390x'),
            'opensuse-tumbleweed': ('x86_64', 'aarch64', 'ppc64le'),
        }
        self.assertEqual(families, LOCAL.NATIVE_CHROOTS)
        for machine in ('x86_64', 'aarch64', 'ppc64le', 's390x'):
            with patch.object(LOCAL.platform, 'machine', return_value=machine):
                for family, architectures in families.items():
                    for target in ('x86_64', 'aarch64', 'ppc64le', 's390x', 'i586', 'i686', 'riscv64'):
                        name = family + '-' + target
                        with self.subTest(machine=machine, chroot=name):
                            if target == machine and target in architectures:
                                self.assertEqual(name, LOCAL.native_chroot(name))
                            else:
                                with self.assertRaises(ValueError):
                                    LOCAL.native_chroot(name)
                for name in ('amazonlinux-2028-' + machine, 'opensuse-leap-16.1-' + machine,
                             'opensuse-leap-16.0-../other', 'opensuse-tumbleweed-../other'):
                    with self.assertRaises(ValueError):
                        LOCAL.native_chroot(name)

    def test_new_target_preparation_keeps_full_product_builds_opt_in(self):
        for chroot in ('amazonlinux-2027-x86_64', 'opensuse-tumbleweed-x86_64'):
            with self.subTest(chroot=chroot), \
                    patch.object(LOCAL.platform, 'system', return_value='Linux'), \
                    patch.object(LOCAL.platform, 'machine', return_value='x86_64'), \
                    patch.object(LOCAL.shutil, 'which', return_value='/fixture/tool'), \
                    patch.object(LOCAL, 'prepare', return_value=self.root) as prepare, \
                    patch.object(LOCAL, 'build') as build, \
                    patch('sys.argv', ['copr-local.py', '--chroot', chroot, '--prepare-only']):
                LOCAL.main()
                self.assertEqual(chroot, prepare.call_args.args[1])
                build.assert_not_called()

    def test_real_el9_rpmbuild_runs_local_spec_build_and_check_with_a_tiny_fixture(self):
        engine = os.environ.get('BIFROEST_TEST_COPR_LOCAL_RUNTIME')
        if not engine:
            self.skipTest('set BIFROEST_TEST_COPR_LOCAL_RUNTIME=docker or podman for the small EL9 RPM fixture')
        self.assertIn(engine, ('docker', 'podman'))
        name = 'bifroest-local-spec-' + hashlib.sha256(str(self.root).encode()).hexdigest()[:16]
        image = 'localhost/' + name
        self.addCleanup(lambda: subprocess.run([engine, 'image', 'rm', image],
                                               capture_output=True, timeout=30))
        self.addCleanup(lambda: subprocess.run([engine, 'rm', '--force', name],
                                               capture_output=True, timeout=30))
        self.addCleanup(lambda: subprocess.run([engine, 'rm', '--force', name + '-fixture'],
                                               capture_output=True, timeout=30))
        def run(*args):
            result = subprocess.run(args, capture_output=True, text=True, timeout=300)
            self.assertEqual(0, result.returncode, result.stdout + result.stderr)
            return result.stdout
        base = 'docker.io/library/almalinux@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047'
        run(engine, 'run', '--name', name, '--memory=256m', '--memory-swap=256m', '--pids-limit=64',
            base, 'sh', '-ec', 'dnf -y --setopt=install_weak_deps=False install '
            'rpm-build python3.12 dnf-plugins-core createrepo_c && dnf clean all')
        run(engine, 'commit', name, image)
        for directory in ('SOURCES', 'SPECS'):
            (self.root / directory).mkdir()
        (self.root / 'SPECS/local.spec').write_text(LOCAL.local_spec(self.spec, self.snapshot))
        wasm_requirement = next(line.partition(':')[2].strip() for line in self.spec.splitlines()
                                if line.startswith('BuildRequires:') and 'golang-tests' in line)
        # Empty RPM fixtures exercise the real dependency evaluator, not a compiler.
        (self.root / 'SPECS/wasm.spec').write_text("""# Bound memory while packing these tiny, empty dependency fixtures.
%global _binary_payload w1.gzdio
%global _source_payload w1.gzdio
%global _smp_build_ncpus 1
Name: bifroest-wasm-fixture
Version: 1
Release: 1
Summary: Conditional SDK runtime dependency fixture
License: Apache-2.0
BuildArch: noarch
BuildRequires: @WASM_REQUIREMENT@
%if 0%{?fixture_split_sdk}
BuildRequires: golang >= 1.26.9
%endif
Requires: @WASM_REQUIREMENT@
%description
Consumer of the shared SRPM's exact WASM runtime dependency.
%package bin
Summary: Split SDK capability fixture
Provides: golang-bin
%description bin
Only the capability; no compiler or runtime.
%package sdk
Summary: Split SDK metapackage fixture
Provides: golang = 1.26.11
Requires: %{name}-bin = %{version}-%{release}
%description sdk
Only package dependencies; no compiler or runtime.
%package runtime
Summary: Separate SDK runtime fixture
Provides: golang-tests
Requires: %{name}-sdk = %{version}-%{release}
%description runtime
Only an empty file; no executable code.
%install
install -D -m0644 /dev/null %{buildroot}/usr/lib/golang/lib/wasm/wasm_exec.js
%files
%files bin
%files sdk
%files runtime
/usr/lib/golang/lib/wasm/wasm_exec.js
""".replace('@WASM_REQUIREMENT@', wasm_requirement))
        # The real Spec and real scriptlets, but deliberately no product compiler.
        builder = b"""from pathlib import Path
import sys
assert '--local' in sys.argv and 'pr-815' in sys.argv
assert sys.argv[sys.argv.index('--pam-family') + 1] == 'redhat'
if sys.argv[1] == 'build':
    root = Path('var/copr/payload')
    (root / 'usr/bin').mkdir(parents=True)
    (root / 'etc').mkdir()
    binary = root / 'usr/bin/bifroest'
    binary.write_text('#!/bin/sh\\nexit 0\\n')
    binary.chmod(0o755)
    (root / '.rpm-files').write_text('/usr/bin/bifroest\\n')
elif sys.argv[1] == 'check':
    assert Path('var/copr/payload/usr/bin/bifroest').is_file()
else:
    raise SystemExit(1)
"""
        files = {'contrib/packages/linux/copr-build.py': builder}
        for script in ('postinstall', 'preremove', 'postremove'):
            files['contrib/packages/linux/' + script] = (PACKAGES / script).read_bytes()
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode='w') as archive:
            for path, data in files.items():
                member = tarfile.TarInfo(path)
                member.size, member.mode = len(data), 0o644
                archive.addfile(member, io.BytesIO(data))
        compressed = subprocess.check_output(['zstd', '-q', '-c'], input=tar.getvalue())
        (self.root / 'SOURCES' / LOCAL.SOURCE).write_bytes(compressed)
        (self.root / 'SOURCES/bifroest-checksums.txt').write_text(
            hashlib.sha256(compressed).hexdigest() + '  ' + LOCAL.SOURCE + '\n')
        script = """set -eu
export OMP_NUM_THREADS=1
owner=$(stat -c '%u:%g' /fixture)
trap 'chown -R "$owner" /fixture' EXIT
# Skip only the fixture's unused product BuildRequires, never in the local tool.
for family in redhat amazon amazon2027 suse tumbleweed; do
    case "$family" in
        redhat) macro='rhel 9'; python=python3.12; policy=redhat; dependency=authselect ;;
        amazon) macro='amzn 2023'; python=python3.12; policy=redhat; dependency=authselect ;;
        amazon2027) macro='amzn 2027'; python=python3; policy=redhat; dependency=authselect ;;
        suse) macro='suse_version 1600'; python=python3; policy=suse; dependency=pam-config ;;
        tumbleweed) macro='suse_version 1699'; python=python3; policy=suse; dependency=pam-config ;;
    esac
    # Keep each macro value a single argument; never evaluate shell text.
    rpmspec -P --define 'rhel 0' --define 'amzn 0' --define 'suse_version 0' \\
        --define "$macro" /fixture/SPECS/local.spec > "/fixture/parsed-$family.spec"
    grep -F "$python contrib/packages/linux/copr-build.py build --local" "/fixture/parsed-$family.spec"
    grep -F -- "--pam-family \\"$policy\\"" "/fixture/parsed-$family.spec"
    grep -E "^Requires: +$dependency$" "/fixture/parsed-$family.spec"
    if [ "$policy" = suse ]; then
        if grep -E '^Requires: +authselect$' "/fixture/parsed-$family.spec"; then exit 1; fi
    fi
    rpmspec -q --buildrequires --define 'rhel 0' --define 'amzn 0' --define 'suse_version 0' \\
        --define "$macro" /fixture/SPECS/local.spec | sort > "/fixture/deps-$family"
done
for family in amazon amazon2027 suse tumbleweed; do
    cmp /fixture/deps-redhat "/fixture/deps-$family"
done
rpmbuild -ba --nodeps --define '_topdir /fixture' /fixture/SPECS/local.spec
rpm -qp --qf '%{VERSION}-%{RELEASE}\\n' /fixture/RPMS/*/*.rpm
rpm -qp --requires /fixture/SRPMS/*.src.rpm
# Check both branches of the exact portable dependency in a private, empty RPM DB.
rpmbuild -ba --nodeps --define '_topdir /fixture' /fixture/SPECS/wasm.spec
consumer=/fixture/RPMS/noarch/bifroest-wasm-fixture-1-1.noarch.rpm
compiler=/fixture/RPMS/noarch/bifroest-wasm-fixture-bin-1-1.noarch.rpm
sdk=/fixture/RPMS/noarch/bifroest-wasm-fixture-sdk-1-1.noarch.rpm
runtime=/fixture/RPMS/noarch/bifroest-wasm-fixture-runtime-1-1.noarch.rpm
mkdir /fixture/wasm-db
rpm --dbpath /fixture/wasm-db --initdb
# SUSE-style SDK: no golang-bin capability, so no split runtime is required.
rpm --dbpath /fixture/wasm-db --test -U "$consumer"
# Split SDK: fail until its runtime package is supplied in the same transaction.
if rpm --dbpath /fixture/wasm-db --test -U "$consumer" "$compiler" > /fixture/missing-runtime.log 2>&1; then
    exit 1
fi
grep -F '(golang-tests if golang-bin)' /fixture/missing-runtime.log
rpm --dbpath /fixture/wasm-db --test -U "$consumer" "$compiler" "$sdk" "$runtime"
# RPM transaction checks alone do not exercise DNF builddep's repository lookup.
# Resolve the fixture SRPMs offline through the real plugin and a tiny repository.
mkdir /fixture/wasm-repo
cp "$compiler" "$sdk" "$runtime" /fixture/wasm-repo/
createrepo_c --workers=1 /fixture/wasm-repo
rpmbuild -bs --nodeps --define '_topdir /fixture' --define 'fixture_split_sdk 1' \\
    --define '_srcrpmdir /fixture/split-source' /fixture/SPECS/wasm.spec
for family in without-bin split; do
    case "$family" in
        without-bin) source=/fixture/SRPMS/bifroest-wasm-fixture-1-1.src.rpm ;;
        split) source=/fixture/split-source/bifroest-wasm-fixture-1-1.src.rpm ;;
    esac
    dnf -y --disablerepo='*' --repofrompath=fixture,file:///fixture/wasm-repo \\
        --enablerepo=fixture --setopt=fixture.gpgcheck=False --setopt=install_weak_deps=False \\
        --installroot="/fixture/dnf-$family" --releasever=9 builddep "$source"
done
if rpm --root /fixture/dnf-without-bin -q --whatprovides golang-tests; then exit 1; fi
rpm --root /fixture/dnf-split -q --whatprovides golang golang-bin golang-tests
test -f /fixture/dnf-split/usr/lib/golang/lib/wasm/wasm_exec.js
# Missing runtime providers must fail during builddep, not during compilation.
if dnf -y --disablerepo='*' --repofrompath=fixture,file:///fixture/wasm-repo \\
    --enablerepo=fixture --setopt=fixture.gpgcheck=False --exclude=bifroest-wasm-fixture-runtime \\
    --installroot=/fixture/dnf-missing --releasever=9 builddep \\
    /fixture/split-source/bifroest-wasm-fixture-1-1.src.rpm > /fixture/dnf-missing.log 2>&1; then
    exit 1
fi
grep -F 'conflicting requests' /fixture/dnf-missing.log
"""
        raw = run(engine, 'run', '--rm', '--name', name + '-fixture', '--network=none',
                  '--memory=256m', '--memory-swap=256m', '--pids-limit=64', '--security-opt=label=disable',
                  '-v', str(self.root) + ':/fixture:rw', image, 'sh', '-ec', script)
        self.assertIn('0.0.0-0.local.1234567890.cccccccccccc', raw)
        self.assertIn('golang >= 1.26.9', raw)
        self.assertIn('(python3 >= 3.12 or python3.12 >= 3.12)', raw)
        self.assertIn('(golang-tests if golang-bin)', raw)
