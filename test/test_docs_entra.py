from pathlib import Path
import re
import shlex
from unittest import TestCase

import yaml


ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / 'docs'


def setup_steps(guide):
    section = guide.split('## 2. Configure Microsoft Entra ID', 1)[1].split('\n## ', 1)[0]
    return re.findall(r'^\d+\.[ \t]+(.*?)(?=^\d+\.[ \t]+|\Z)',
                      section, re.MULTILINE | re.DOTALL)


class EntraGuideDocumentationTest(TestCase):
    def test_entra_guides_are_linked_from_their_indexes_and_navigation(self):
        config = yaml.load((ROOT / 'mkdocs.yml').read_text(encoding='utf-8'), Loader=yaml.BaseLoader)
        home = next(item['Home'] for item in config['nav'] if 'Home' in item)
        guides = next(item['Guides'] for item in home if 'Guides' in item)
        overview = (DOCS / 'guides/index.md').read_text(encoding='utf-8')
        for protocol in ('oidc', 'saml'):
            with self.subTest(protocol=protocol):
                relative = f'guides/{protocol}/entra-id-{protocol}-ssh.md'
                section = next(item[f'{protocol.upper()} login'] for item in guides
                               if isinstance(item, dict) and f'{protocol.upper()} login' in item)
                children = [target for entry in section[1:] if isinstance(entry, dict) for target in entry.values()]
                self.assertIn(relative, children)
                index = (DOCS / f'guides/{protocol}/index.md').read_text(encoding='utf-8')
                self.assertIn(f'](entra-id-{protocol}-ssh.md)', index)
                self.assertIn(f']({protocol}/entra-id-{protocol}-ssh.md)', overview)

    def test_entra_walkthroughs_use_matching_steps_and_local_https(self):
        for protocol in ('oidc', 'saml'):
            with self.subTest(protocol=protocol):
                page = DOCS / f'guides/{protocol}/entra-id-{protocol}-ssh.md'
                guide = page.read_text(encoding='utf-8')
                example = yaml.safe_load(
                    (ROOT / f'contrib/examples/entra-id-{protocol}/configuration.yaml').read_text(encoding='utf-8'))
                self.assertEqual([
                    'What you need', '1. Prepare the example', '2. Configure Microsoft Entra ID',
                    '3. Start Bifröst', '4. Log in with', '5. Stop',
                    'Troubleshooting', 'Next steps',
                ], re.findall(r'^## (.+?)(?: \{:.*)?$', guide, re.MULTILINE))
                self.assertEqual(['127.0.0.1:2222'], example['ssh']['addresses'])
                self.assertEqual(['127.0.0.1:8443'], example['http']['addresses'])
                self.assertEqual(['127.0.0.1'], example['http']['domains'])
                self.assertEqual({'dummy': True}, example['http']['tls'])
                self.assertNotIn('allowLoopbackHttp', example['http'])
                flow, = example['flows']
                self.assertEqual('entra', flow['name'])
                self.assertEqual('^Entra$', flow['requirement']['http']['includedSlug'])
                self.assertFalse(flow['http']['requestUser'])
                self.assertEqual('dummy', flow['environment']['type'])
                self.assertEqual(protocol.upper() + ' login successful.\n', flow['environment']['banner'])
                self.assertIn(f'https://127.0.0.1:8443/#{flow["discoverAsSlug"]}', guide)
                self.assertIn('Never use dummy TLS in production', guide)
                self.assertEqual(2, guide.count(
                    'If your browser shows a certificate warning, accept it only for this local test.'))
                self.assertIn('Run only one Entra example at a time', guide)
                for target in re.findall(r'\]\(([^)]+)\)', guide):
                    if '://' in target or target.startswith('#'):
                        continue
                    self.assertTrue((page.parent / target.split('#', 1)[0]).is_file(), target)
                other = 'saml' if protocol == 'oidc' else 'oidc'
                self.assertIn(f'](../{other}/entra-id-{other}-ssh.md)', guide)

    def test_entra_downloads_use_existing_examples_in_both_shells(self):
        for protocol in ('oidc', 'saml'):
            guide = (DOCS / f'guides/{protocol}/entra-id-{protocol}-ssh.md').read_text(encoding='utf-8')
            preparation = guide.split('## 1. Prepare the example', 1)[1].split('## 2.', 1)[0]
            blocks = re.findall(r'^```(\w+)\n(.*?)^```', preparation, re.MULTILINE | re.DOTALL)
            self.assertEqual(['bash', 'powershell'], [language for language, _ in blocks])
            base = f'<<asset_url("", True)>>contrib/examples/entra-id-{protocol}/'
            for language, body in blocks:
                with self.subTest(protocol=protocol, shell=language):
                    self.assertIn(f'mkdir bifroest-entra-{protocol}', body)
                    self.assertIn(f'cd bifroest-entra-{protocol}', body)
                    command, = re.findall(r'^(?:curl|Invoke-WebRequest) .+$', body, re.MULTILINE)
                    args = shlex.split(command.replace(base, 'https://example.org/'))
                    option = '-o' if language == 'bash' else '-OutFile'
                    self.assertEqual('configuration.yaml', args[args.index(option) + 1])
                    self.assertIn('https://example.org/configuration.yaml', args)
                    self.assertIn(base + 'configuration.yaml', body)
                    self.assertTrue((ROOT / f'contrib/examples/entra-id-{protocol}/configuration.yaml').is_file())

    def test_both_accounts_are_assigned_but_only_one_has_the_login_role(self):
        for protocol in ('oidc', 'saml'):
            guide = (DOCS / f'guides/{protocol}/entra-id-{protocol}-ssh.md').read_text(encoding='utf-8')
            with self.subTest(protocol=protocol):
                self.assertIn('| Bifröst login | `Bifroest.Login` |', guide)
                self.assertIn('| Bifröst test only | `Bifroest.TestOnly` |', guide)
                self.assertIn('**Users/Groups**', guide)
                assignment_steps = [step for step in setup_steps(guide) if 'Assignment required?' in step]
                self.assertEqual(1, len(assignment_steps))
                assignment = re.sub(r'[*`]', '', assignment_steps[0])
                self.assertRegex(assignment, r'(?i)\b(?:enable(?:d)?|yes)\b')
                self.assertNotRegex(assignment, r'(?i)\b(?:disable(?:d)?|no)\b')
                self.assertIn('Entra ID P1 or P2; nested groups are not supported', guide)
                self.assertIn('Direct user assignments need no premium', guide)
                self.assertIn('disabling the role definition alone does not remove existing assignments', guide)
                login = guide.split('### SSH {: #ssh-login }', 1)[1]
                ssh, browser = login.split('### Browser {: #browser-login }', 1)
                browser = browser.split('## 5. Stop', 1)[0]
                self.assertIn('ssh -p 2222 127.0.0.1', ssh)
                self.assertEqual(['1', '2', '3', '4'], re.findall(r'^(\d)\. ', ssh, re.MULTILINE))
                self.assertIn('Select the two-character code', ssh)
                self.assertIn(f'**`{protocol.upper()} login successful.`** and disconnects', ssh)
                self.assertIn('Bifröst denies access because the account lacks `Bifroest.Login`', ssh)
                self.assertEqual(['1', '2', '3'], re.findall(r'^(\d)\. ', browser, re.MULTILINE))
                self.assertIn(f'Choose **{protocol.upper()}**', browser)
                for section in (ssh, browser):
                    self.assertIn('**Bifröst test only** account in a private browser window', section)

    def test_oidc_uses_tenant_scoped_code_flow_and_id_token_roles(self):
        guide = (DOCS / 'guides/oidc/entra-id-oidc-ssh.md').read_text(encoding='utf-8')
        conf = yaml.safe_load((ROOT / 'contrib/examples/entra-id-oidc/configuration.yaml').read_text(encoding='utf-8'))
        auth = conf['flows'][0]['authorization']
        self.assertEqual('oidcAuthorizationCode', auth['type'])
        self.assertEqual('https://login.microsoftonline.com/YOUR_TENANT_ID/v2.0', auth['issuer'])
        self.assertEqual('YOUR_CLIENT_ID', auth['clientId'])
        self.assertEqual('YOUR_CLIENT_SECRET', auth['clientSecret'])
        self.assertEqual(['openid', 'profile', 'offline_access'], auth['scopes'])
        self.assertTrue(auth['retrieveIdToken'])
        self.assertFalse(auth['retrieveUserInfo'])
        self.assertNotIn('allowLoopbackHttp', auth)
        self.assertEqual('{{ has "Bifroest.Login" (index .authorization.idToken "roles") }}',
                         conf['flows'][0]['environment']['loginAllowed'])
        for value in [
            'https://127.0.0.1:8443/login/callback',
            'Single tenant', '**Web**', 'PKCE S256',
            'Leave implicit/hybrid grants disabled', '**Value**, not its Secret ID',
            'Grant admin consent', 'remove the', '`User.Read`', 'out of source control',
            'refresh does not guarantee current roles',
        ]:
            self.assertIn(value, guide)

    def test_saml_uses_app_metadata_stable_subject_and_explicit_role_attribute(self):
        guide = (DOCS / 'guides/saml/entra-id-saml-ssh.md').read_text(encoding='utf-8')
        conf = yaml.safe_load((ROOT / 'contrib/examples/entra-id-saml/configuration.yaml').read_text(encoding='utf-8'))
        flow, = conf['flows']
        auth = flow['authorization']
        self.assertEqual('saml', auth['type'])
        self.assertTrue(auth['idpFile'].startswith('./'))
        self.assertEqual({'attribute': 'SubjectId'}, auth['subject'])
        self.assertEqual('8h', auth['maxAuthenticationAge'])
        self.assertNotIn('entityId', auth)
        self.assertNotIn('attributes', auth)
        self.assertNotIn('rememberMe', auth)
        self.assertEqual('{{ has "Bifroest.Login" (index .authorization.attributes "Roles") }}',
                         flow['environment']['loginAllowed'])
        for value in [
            'https://127.0.0.1:8443/saml/entra',
            'https://127.0.0.1:8443/login/saml/entra/acs',
            'Non-gallery', 'App registrations', 'All applications',
            '| `SubjectId` | `user.objectid` |',
            '| `Roles` | `user.assignedroles` |',
            '**Namespace** empty', 'Sign SAML assertion', 'SHA-256',
            'Federation Metadata XML',
            'no browserless refresh or automatic detection of later role removal',
        ]:
            self.assertIn(value, guide)

    def test_saml_metadata_filename_matches_download_and_troubleshooting(self):
        guide = (DOCS / 'guides/saml/entra-id-saml-ssh.md').read_text(encoding='utf-8')
        conf = yaml.safe_load((ROOT / 'contrib/examples/entra-id-saml/configuration.yaml').read_text(encoding='utf-8'))
        filename = Path(conf['flows'][0]['authorization']['idpFile']).name
        downloads = [step for step in setup_steps(guide)
                     if 'Federation Metadata XML' in step and 'Download' in step]
        self.assertEqual(1, len(downloads))
        self.assertIn(f'`{filename}`', downloads[0])
        troubleshooting = guide.split('## Troubleshooting', 1)[1].split('\n## ', 1)[0]
        self.assertIn(f'`{filename}`', troubleshooting)

    def test_examples_do_not_ship_tenant_metadata_or_credentials(self):
        for protocol in ('oidc', 'saml'):
            directory = ROOT / f'contrib/examples/entra-id-{protocol}'
            self.assertEqual(['configuration.yaml'], sorted(path.name for path in directory.iterdir()))
