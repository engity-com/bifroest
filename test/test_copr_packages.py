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
        self.save_snapshot()

    def save_snapshot(self):
        (self.root / 'source-bundle.json').write_text(json.dumps(self.snapshot))

    def test_only_supported_native_architectures(self):
        for machine, arch in [('x86_64', 'amd64'), ('aarch64', 'arm64')]:
            self.assertEqual(arch, COPR.architecture(machine))
        with self.assertRaises(ValueError):
            COPR.architecture('riscv64')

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
        (work / 'build.json').write_text(json.dumps({
            'version': 'v1.2.3', 'edition': 'extended', 'architecture': 'amd64', 'revision': 'a' * 40,
        }))
        with patch.object(COPR, 'architecture', return_value='amd64'), \
                patch.object(COPR, 'run', return_value=subprocess.CompletedProcess([], 0, 'Bifroest v1.2.3', '')):
            COPR.check(self.root, 'v1.2.3', 'extended', work)
            installed.write_bytes(b'different executable')
            with self.assertRaisesRegex(ValueError, 'differs'):
                COPR.check(self.root, 'v1.2.3', 'extended', work)

    def test_spec_requires_module_minimum_and_reuses_passive_service_hooks(self):
        spec = (PACKAGES / 'bifroest.spec').read_text()
        self.assertIn('%global upstream_version @UPSTREAM_VERSION@\n', spec)
        self.assertNotRegex(spec, r'(?m)^%global upstream_version [0-9]')
        minimum = re.search(r'^go (\S+)$', (ROOT / 'go.mod').read_text(), re.M)[1]
        self.assertIn('BuildRequires:  golang >= ' + minimum + '\n', spec)
        self.assertIn('Name:           bifroest\n', spec)
        self.assertIn('Conflicts:      bifroest-extended\n', spec)
        self.assertIn('ExclusiveArch:  x86_64 aarch64', spec)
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
