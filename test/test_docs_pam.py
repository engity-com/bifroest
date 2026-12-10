from pathlib import Path
from unittest import TestCase


ROOT = Path(__file__).resolve().parents[1]


class PamDocumentationTest(TestCase):
    def test_platform_defaults_and_manual_installation_are_explicit(self):
        reference = (ROOT / 'docs/reference/authorization/local.md').read_text()
        sections = {}
        for anchor, default in (
                ('property-pamService-linux-extended', 'bifroest'),
                ('property-pamService-macos', 'sshd'),
                ('property-pamService-else', '""')):
            with self.subTest(platform=anchor):
                marker = '{: #' + anchor + '}'
                self.assertIn(marker, reference)
                section = reference.split(marker, 1)[1].split('\n#', 1)[0].strip()
                default_paragraph = section.split('\n\n', 1)[0]
                self.assertIn('`' + default + '`', default_paragraph)
                sections[anchor] = section
        for token in ('/etc/pam.d/bifroest', 'contrib/packages/linux', 'TGZ',
                      '0644', 'pamService: sshd'):
            self.assertIn(token, sections['property-pamService-linux-extended'])
        browser = (ROOT / 'docs/guides/browser-access.md').read_text()
        self.assertIn('/etc/pam.d/bifroest', browser)
        self.assertNotIn('/etc/pam.d/sshd', browser)

    def test_upgrade_calls_out_policy_change_without_rewriting_configuration(self):
        upgrade = (ROOT / 'docs/setup/upgrade.md').read_text()
        self.assertIn('default changes from `sshd` to `bifroest`', upgrade)
        self.assertIn('pamService: sshd', upgrade)
        self.assertIn('macOS still defaults to `sshd`', upgrade)

    def test_package_templates_preserve_system_policy_and_deny_unused_phases(self):
        packages = ROOT / 'contrib/packages/linux'
        for family in ('debian', 'redhat', 'archlinux'):
            policy = (packages / ('pam-' + family)).read_text()
            self.assertIn('account    required     pam_nologin.so', policy)
            self.assertIn('password   required     pam_deny.so', policy)
            self.assertIn('session    required     pam_deny.so', policy)
            self.assertNotIn('pam_unix.so', policy)
            self.assertNotIn('pam_permit.so', policy)
        spec = (packages / 'bifroest.spec').read_text()
        self.assertIn('Requires:       authselect\n', spec)
        source = (ROOT / 'cmd/package-linux/main.go').read_text()
        self.assertIn('if *edition == "extended"', source)
        self.assertIn('PAMProfileContent("rpm", *root)', source)
        workflow = (ROOT / '.github/workflows/build.yml').read_text()
        self.assertIn('run: mise run test:packages:pam', workflow)
