import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ROOT / 'contrib/packages/linux'
SPEC = importlib.util.spec_from_file_location('bifroest_copr_build', PACKAGES / 'copr-build.py')
COPR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COPR)


class CoprPackagesTest(TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.snapshot = {
            'schemaVersion': 1, 'dirty': False, 'version': 'v1.2.3',
            'revision': 'a' * 40, 'sourceDateEpoch': 1234567890,
            'variant': 'with-webui', 'parentSHA256': 'b' * 64,
        }
        for name in ('offline/webui-build.json', 'offline/tools/go-licenses/vendor/modules.txt'):
            filename = self.root / name
            filename.parent.mkdir(parents=True, exist_ok=True)
            filename.write_text('fixture')
        for family in ('redhat', 'suse'):
            filename = self.root / ('contrib/packages/linux/pam-' + family)
            filename.parent.mkdir(parents=True, exist_ok=True)
            filename.write_bytes((PACKAGES / ('pam-' + family)).read_bytes())
        self.save_snapshot()

    def save_snapshot(self):
        (self.root / 'source-bundle.json').write_text(json.dumps(self.snapshot))

    def stage_profile(self, work, family='redhat'):
        target = work / 'payload/etc/pam.d/bifroest'
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((PACKAGES / ('pam-' + family)).read_bytes())
        return target

    def test_only_supported_native_architectures(self):
        for machine, arch in [('i386', '386'), ('i686', '386'), ('x86_64', 'amd64'),
                              ('x86_64_v2', 'amd64'), ('aarch64', 'arm64'), ('riscv64', 'riscv64')]:
            self.assertEqual(arch, COPR.architecture(machine))
        for machine, arch in [('ppc64le', 'ppc64le'), ('s390x', 's390x')]:
            self.assertEqual(arch, COPR.architecture(machine))
        for machine in ('ppc64', 'unknown'):
            with self.subTest(machine=machine), self.assertRaises(ValueError):
                COPR.architecture(machine)

    def test_rejects_mismatched_or_unprepared_bundles_before_running_go(self):
        for key, value in [('dirty', True), ('version', 'v9.9.9'), ('schemaVersion', 99),
                           ('variant', ''), ('parentSHA256', 'not-a-digest')]:
            with self.subTest(key=key):
                with patch.dict(self.snapshot, {key: value}):
                    self.save_snapshot()
                    with patch.object(COPR, 'run') as run:
                        with self.assertRaises(ValueError):
                            COPR.build(self.root, 'v1.2.3', 'extended', self.root / 'work')
                        run.assert_not_called()
        self.save_snapshot()

    def test_vendored_sources_are_mandatory_even_if_a_host_tool_exists(self):
        (self.root / 'offline/tools/go-licenses/vendor/modules.txt').unlink()
        with patch.object(COPR, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'vendored licensing tool'):
                COPR.build(self.root, 'v1.2.3', 'extended', self.root / 'work')
            run.assert_not_called()

    def test_local_mode_only_allows_development_versions_not_dirty_or_unprepared_inputs(self):
        self.snapshot['version'] = 'pr-815'
        self.save_snapshot()
        with self.assertRaisesRegex(ValueError, 'fixed release tag'):
            COPR.release_bundle(self.root, 'pr-815')
        self.assertEqual(self.snapshot, COPR.release_bundle(self.root, 'pr-815', local=True))
        for key, value in [('dirty', True), ('variant', ''), ('parentSHA256', 'bad'),
                           ('version', 'other')]:
            with self.subTest(key=key), patch.dict(self.snapshot, {key: value}):
                self.save_snapshot()
                with self.assertRaises(ValueError):
                    COPR.release_bundle(self.root, 'pr-815', local=True)
        self.snapshot['version'] = 'pr-815\n%evil'
        self.save_snapshot()
        with self.assertRaises(ValueError):
            COPR.release_bundle(self.root, self.snapshot['version'], local=True)

    def test_build_uses_native_go_and_the_existing_offline_entry_point(self):
        commands = []

        def capture(args, root, env=None, capture=False):
            commands.append(([str(value) for value in args], root, dict(env)))
            return subprocess.CompletedProcess(args, 0, stdout='', stderr='')

        with patch.object(COPR, 'architecture', return_value='arm64'), \
                patch.object(COPR, 'run', side_effect=capture), \
                patch.dict(os.environ, {'GITHUB_TOKEN': 'not-for-copr', 'GOROOT': '/wrong',
                                        'GONOSUMDB': '*', 'GOPRIVATE': '*'}):
            COPR.build(self.root, 'v1.2.3', 'extended', self.root / 'work')
        self.assertEqual(['go', 'run', './cmd/source-bundle', 'verify', '--profile=all'], commands[0][0])
        application = next(command for command in commands if command[0][:2] == ['sh', './build.sh'])
        self.assertIn('--edition=extended', application[0])
        self.assertIn('--arch=arm64', application[0])
        for _, _, env in commands:
            self.assertNotIn('GITHUB_TOKEN', env)
            self.assertNotIn('GOROOT', env)
            for key, value in [('GOPROXY', 'off'), ('GOSUMDB', 'off'),
                               ('GOTOOLCHAIN', 'local'), ('BIFROEST_SKIP_TOOL_VERSION_CHECKS', '1'),
                               ('SOURCE_DATE_EPOCH', '1234567890')]:
                self.assertEqual(value, env[key])
            for key in ('GOPRIVATE', 'GONOPROXY', 'GONOSUMDB', 'GOINSECURE'):
                self.assertEqual('', env[key])
        self.assertTrue(any(command[0][0].endswith('/package-linux') for command in commands))
        for command in commands:
            self.assertFalse(any(value in command[0] for value in ('bun', 'mise', 'nfpm', './cmd/build')))
            self.assertNotEqual(['go', 'install'], command[0][:2])
        with self.assertRaises(ValueError):
            COPR.build(self.root, 'v1.2.3', 'generic', self.root / 'generic')

    def test_rpm_target_controls_binary_identity_independently_of_kernel_and_host_tuning(self):
        for target, arch in [('i386', '386'), ('i686', '386'),
                             ('x86_64_v2', 'amd64'), ('riscv64', 'riscv64'),
                             ('ppc64le', 'ppc64le'), ('s390x', 's390x')]:
            with self.subTest(target=target):
                commands = []

                def capture(args, root, env=None, capture=False):
                    commands.append(([str(value) for value in args], dict(env)))
                    return subprocess.CompletedProcess(args, 0, stdout='', stderr='')

                work = self.root / target
                with patch.object(COPR.platform, 'machine', return_value='x86_64') as machine, \
                        patch.object(COPR, 'run', side_effect=capture), \
                        patch.dict(os.environ, {'GOARCH': 'ppc64le', 'GOAMD64': 'v4',
                                                'GO386': 'softfloat', 'GORISCV64': 'rva23u64',
                                                'GOPPC64': 'power10'}):
                    COPR.build(self.root, 'v1.2.3', 'extended', work, target)
                    machine.assert_not_called()
                metadata = json.loads((work / 'build.json').read_text())
                self.assertEqual(arch, metadata['architecture'])
                for _, env in commands:
                    self.assertEqual(arch, env['GOARCH'])
                    self.assertEqual('v1', env['GOAMD64'])
                    self.assertEqual('sse2' if arch == '386' else '', env['GO386'])
                    self.assertEqual('rva20u64' if arch == 'riscv64' else '', env['GORISCV64'])
                    self.assertEqual('power8' if arch == 'ppc64le' else '', env['GOPPC64'])
                application = next(args for args, _ in commands if args[:2] == ['sh', './build.sh'])
                self.assertIn('--arch=' + arch, application)
                stager = next(args for args, _ in commands if args[0].endswith('/package-linux'))
                self.assertIn('--arch=' + arch, stager)

    def test_cli_passes_rpm_target_to_build_and_check(self):
        for phase in ('build', 'check'):
            with self.subTest(phase=phase), \
                    patch.object(COPR, phase) as action, \
                    patch.object(COPR, 'ROOT', self.root), \
                    patch('sys.argv', ['copr-build.py', phase, '--version', 'v1.2.3',
                                       '--edition', 'extended', '--rpm-arch', 'i686',
                                       '--work', str(self.root / 'work')]):
                COPR.main()
                action.assert_called_once_with(
                    self.root, 'v1.2.3', 'extended', (self.root / 'work').resolve(), 'i686',
                    local=False, pam_family='redhat')

    def test_local_cli_opt_in_is_explicit_for_both_phases(self):
        for phase in ('build', 'check'):
            with self.subTest(phase=phase), patch.object(COPR, phase) as action, \
                    patch.object(COPR, 'ROOT', self.root), \
                    patch('sys.argv', ['copr-build.py', phase, '--local', '--version', 'pr-815',
                                       '--edition', 'extended', '--rpm-arch', 'x86_64',
                                       '--work', str(self.root / 'work')]):
                COPR.main()
                action.assert_called_once_with(
                    self.root, 'pr-815', 'extended', (self.root / 'work').resolve(), 'x86_64',
                    local=True, pam_family='redhat')

    def test_local_build_keeps_the_offline_pipeline_and_marks_its_vendor(self):
        self.snapshot['version'] = 'pr-815'
        self.save_snapshot()
        with patch.object(COPR, 'run') as run:
            COPR.build(self.root, 'pr-815', 'extended', self.root / 'local-work',
                       'x86_64', local=True)
        calls = run.call_args_list
        self.assertEqual(['go', 'run', './cmd/source-bundle', 'verify', '--profile=all'], calls[0].args[0])
        application = next(call for call in calls if call.args[0][:2] == ['sh', './build.sh'])
        self.assertIn('--vendor=Engity GmbH (local Mock test)', application.args[0])
        for call in calls:
            self.assertEqual('off', call.args[2]['GOPROXY'])
            self.assertEqual('off', call.args[2]['GOSUMDB'])
            self.assertEqual('local', call.args[2]['GOTOOLCHAIN'])

    def test_bootstrap_has_no_tool_download_or_archive_extraction_path(self):
        script = (PACKAGES / 'copr-build.py').read_text()
        for token in ('urllib', 'urlopen', 'extractall', 'go.dev/dl', 'go install'):
            self.assertNotIn(token, script)
        self.assertFalse((PACKAGES / 'copr-tools.json').exists())

    def test_check_binds_staged_binary_to_its_own_copr_build(self):
        work = self.root / 'work'
        installed = work / 'payload/usr/bin/bifroest'
        installed.parent.mkdir(parents=True)
        installed.write_bytes(b'own COPR executable')
        (work / 'bifroest').write_bytes(installed.read_bytes())
        self.stage_profile(work)
        (work / 'build.json').write_text(json.dumps({
            'version': 'v1.2.3', 'edition': 'extended', 'architecture': 'amd64', 'revision': 'a' * 40,
            'pamFamily': 'redhat',
        }))
        with patch.object(COPR, 'architecture', return_value='amd64'), \
                patch.object(COPR, 'run', return_value=subprocess.CompletedProcess([], 0, 'Bifroest v1.2.3', '')):
            COPR.check(self.root, 'v1.2.3', 'extended', work)
            installed.write_bytes(b'different executable')
            with self.assertRaisesRegex(ValueError, 'differs'):
                COPR.check(self.root, 'v1.2.3', 'extended', work)

    def test_check_uses_rpm_target_instead_of_kernel_architecture(self):
        for target, arch in [('i686', '386'), ('riscv64', 'riscv64'),
                             ('ppc64le', 'ppc64le'), ('s390x', 's390x')]:
            with self.subTest(target=target):
                work = self.root / target
                installed = work / 'payload/usr/bin/bifroest'
                installed.parent.mkdir(parents=True)
                installed.write_bytes(b'own COPR executable')
                (work / 'bifroest').write_bytes(installed.read_bytes())
                self.stage_profile(work)
                metadata = {'version': 'v1.2.3', 'edition': 'extended',
                            'architecture': arch, 'revision': 'a' * 40, 'pamFamily': 'redhat'}
                (work / 'build.json').write_text(json.dumps(metadata))
                with patch.object(COPR.platform, 'machine', return_value='x86_64') as machine, \
                        patch.object(COPR, 'run', return_value=subprocess.CompletedProcess(
                            [], 0, 'Bifroest v1.2.3', '')):
                    COPR.check(self.root, 'v1.2.3', 'extended', work, target)
                    machine.assert_not_called()
                    metadata['architecture'] = 'amd64'
                    (work / 'build.json').write_text(json.dumps(metadata))
                    with self.assertRaisesRegex(ValueError, 'metadata mismatch'):
                        COPR.check(self.root, 'v1.2.3', 'extended', work, target)

    def test_spec_requires_module_minimum_and_reuses_passive_service_hooks(self):
        spec = (PACKAGES / 'bifroest.spec').read_text()
        self.assertIn('%global upstream_version @UPSTREAM_VERSION@\n', spec)
        self.assertNotRegex(spec, r'(?m)^%global upstream_version [0-9]')
        minimum = re.search(r'^go (\S+)$', (ROOT / 'go.mod').read_text(), re.M)[1]
        self.assertIn('BuildRequires:  golang >= ' + minimum + '\n', spec)
        self.assertIn('Name:           bifroest\n', spec)
        self.assertIn('Conflicts:      bifroest-extended\n', spec)
        architectures = re.search(r'^ExclusiveArch:\s+(.+)$', spec, re.M)[1].split()
        self.assertEqual(['i386', 'i686', 'x86_64', 'x86_64_v2', 'aarch64',
                          'riscv64', 'ppc64le', 's390x'], architectures)
        name = 'bifroest-source-with-webui-bundle.tzst'
        self.assertIn('/releases/download/%{upstream_tag}/' + name, spec)
        self.assertIn('$2 == "' + name + '"', spec)
        self.assertNotIn('bifroest-%{upstream_tag}-source-', spec)
        self.assertNotIn('/latest/', spec)
        self.assertNotIn('nfpm', spec.lower())
        for section, hook in [('%post', 'postinstall'), ('%preun', 'preremove'), ('%postun', 'postremove')]:
            self.assertIn(section + ' -f %{_builddir}/bifroest-%{version}/contrib/packages/linux/' + hook, spec)
        self.assertIn('--enabled=false --start=false', (PACKAGES / 'postinstall').read_text())
        self.assertNotIn('systemd_postun_with_restart', spec)

    def test_spec_selects_parallel_python_for_el9_without_lowering_its_minimum(self):
        spec = (PACKAGES / 'bifroest.spec').read_text()
        self.assertRegex(spec, r'%if 0%\{\?rhel\} == 9 \|\| 0%\{\?amzn\} == 2023\n'
                               r'%global bifroest_python python3\.12\n'
                               r'%else\n%global bifroest_python python3\n%endif')
        self.assertIn('BuildRequires:  (python3 >= 3.12 or python3.12 >= 3.12)\n', spec)
        for phase in ('build', 'check'):
            self.assertIn('%{bifroest_python} contrib/packages/linux/copr-build.py ' + phase, spec)
        self.assertEqual(2, spec.count('--rpm-arch "%{_target_cpu}"'))
        self.assertNotIn('python3 contrib/packages/linux/copr-build.py', spec)

    def test_spec_requires_the_split_sdk_wasm_runtime_in_the_portable_srpm(self):
        dependency = 'BuildRequires:  (golang-tests if golang-bin)'
        depth = 0
        spec = (PACKAGES / 'bifroest.spec').read_text()
        self.assertIn(dependency + '\n', spec)
        for line in spec.splitlines():
            if line.startswith('%if'):
                depth += 1
            elif line == '%endif':
                depth -= 1
            elif line == dependency:
                self.assertEqual(0, depth, 'the shared SRPM must retain this dependency on every source host')
        self.assertNotRegex(spec, r'(?m)^BuildRequires:\s+golang-tests\b')
        self.assertNotRegex(spec, r'(?m)^BuildRequires:.*wasm_exec\.js')

    def test_suse_policy_is_explicit_in_both_build_phases_and_staging(self):
        work = self.root / 'suse'
        with patch.object(COPR, 'run') as run:
            COPR.build(self.root, 'v1.2.3', 'extended', work, 'x86_64', pam_family='suse')
        stager = next(call.args[0] for call in run.call_args_list if str(call.args[0][0]).endswith('/package-linux'))
        self.assertIn('--pam-family=suse', stager)
        self.assertEqual('suse', json.loads((work / 'build.json').read_text())['pamFamily'])
        for phase in ('build', 'check'):
            with patch.object(COPR, phase) as action, \
                    patch('sys.argv', ['copr-build.py', phase, '--version', 'v1.2.3',
                                       '--edition', 'extended', '--rpm-arch', 'x86_64',
                                       '--work', str(work), '--pam-family', 'suse']):
                COPR.main()
                self.assertEqual('suse', action.call_args.kwargs['pam_family'])
        spec = (PACKAGES / 'bifroest.spec').read_text()
        self.assertIn('%if 0%{?suse_version}\nRequires:       pam-config\n%else\n'
                      'Requires:       authselect\n%endif', spec)
        self.assertEqual(2, spec.count('--pam-family "%{bifroest_pam_family}"'))
        with patch.object(COPR, 'run') as run:
            with self.assertRaises(ValueError):
                COPR.build(self.root, 'v1.2.3', 'extended', self.root / 'invalid', pam_family='../suse')
            run.assert_not_called()
        (self.root / 'contrib/packages/linux/pam-suse').unlink()
        with patch.object(COPR, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'PAM profile is missing'):
                COPR.build(self.root, 'v1.2.3', 'extended', self.root / 'missing', pam_family='suse')
            run.assert_not_called()

    def test_check_binds_the_pam_profile_to_the_selected_family(self):
        work = self.root / 'suse-check'
        installed = work / 'payload/usr/bin/bifroest'
        installed.parent.mkdir(parents=True)
        installed.write_bytes(b'own COPR executable')
        (work / 'bifroest').write_bytes(installed.read_bytes())
        profile = self.stage_profile(work, 'suse')
        metadata = {'version': 'v1.2.3', 'edition': 'extended', 'architecture': 'amd64',
                    'revision': 'a' * 40, 'pamFamily': 'suse'}
        (work / 'build.json').write_text(json.dumps(metadata))
        with patch.object(COPR, 'run', return_value=subprocess.CompletedProcess([], 0, 'Bifroest v1.2.3', '')):
            COPR.check(self.root, 'v1.2.3', 'extended', work, 'x86_64', pam_family='suse')
            profile.write_bytes((PACKAGES / 'pam-redhat').read_bytes())
            with self.assertRaisesRegex(ValueError, 'PAM profile differs'):
                COPR.check(self.root, 'v1.2.3', 'extended', work, 'x86_64', pam_family='suse')
            with self.assertRaisesRegex(ValueError, 'metadata mismatch'):
                COPR.check(self.root, 'v1.2.3', 'extended', work, 'x86_64')
