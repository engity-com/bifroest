from pathlib import Path
import json
import re
import shlex
import textwrap
from unittest import TestCase

import yaml


ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / 'docs'
KEYCLOAK = DOCS / 'guides/oidc/keycloak-oidc-ssh.md'
EXAMPLE = ROOT / 'contrib/examples/keycloak'


def keycloak_code_blocks():
    return [
        (language, textwrap.dedent(body))
        for _, language, body in re.findall(
            r'^([ \t]*)```(\w+)[^\n]*\n(.*?)^\1```',
            KEYCLOAK.read_text(), re.MULTILINE | re.DOTALL,
        )
    ]


class OidcGuideDocumentationTest(TestCase):
    def test_keycloak_is_a_child_of_the_oidc_section_index(self):
        config = yaml.load((ROOT / 'mkdocs.yml').read_text(), Loader=yaml.BaseLoader)
        home = next(item['Home'] for item in config['nav'] if 'Home' in item)
        guides = next(item['Guides'] for item in home if 'Guides' in item)
        oidc = next(item['OIDC login'] for item in guides if isinstance(item, dict) and 'OIDC login' in item)
        self.assertEqual(oidc[0], 'guides/oidc/index.md')
        children = [target for entry in oidc[1:] if isinstance(entry, dict) for target in entry.values()]
        self.assertIn('guides/oidc/keycloak-oidc-ssh.md', children)
        self.assertIn('navigation.indexes', config['theme']['features'])
        self.assertTrue((DOCS / 'guides/oidc/index.md').is_file())
        self.assertFalse((DOCS / 'guides/oidc.md').exists())

    def test_keycloak_guide_has_search_metadata_and_incoming_links(self):
        metadata = yaml.safe_load(KEYCLOAK.read_text().split('---', 2)[1])
        for field in ('title', 'description'):
            self.assertIsInstance(metadata[field], str)
            self.assertTrue(metadata[field])
        for relative in ('guides/oidc/index.md', 'guides/index.md'):
            page = DOCS / relative
            targets = re.findall(r'\]\(([^)]+)\)', page.read_text())
            self.assertTrue(any((page.parent / target).resolve() == KEYCLOAK for target in targets))

    def test_oidc_guides_relative_links_resolve(self):
        for page in (DOCS / 'guides/oidc/index.md', KEYCLOAK):
            for target in re.findall(r'\]\(([^)]+)\)', page.read_text()):
                if '://' in target or target.startswith('#'):
                    continue
                with self.subTest(page=page.relative_to(DOCS), target=target):
                    self.assertTrue((page.parent / target.split('#', 1)[0]).is_file())

    def test_keycloak_preparation_and_startup_are_separate_steps(self):
        steps = re.findall(r'^## (\d+)\. ([^\n]+)\n(.*?)(?=^## |\Z)',
                           KEYCLOAK.read_text(), re.MULTILINE | re.DOTALL)
        self.assertEqual([number for number, _, _ in steps],
                         ['1', '2', '3', '4', '5'])
        preparation, startup = steps[0][2], steps[1][2]
        self.assertIn('mkdir', preparation)
        self.assertNotIn('bifroest key generate', preparation)
        self.assertNotIn('docker run', preparation)
        self.assertIn('docker run -it --rm', startup)
        self.assertNotIn('mkdir', startup)
        self.assertNotIn('bifroest key generate', startup)
        for language in ('bash', 'powershell'):
            self.assertIn(f'```{language}', preparation)
            self.assertIn(f'```{language}', startup)

    def test_keycloak_uses_the_automatically_generated_host_key(self):
        guide = KEYCLOAK.read_text()
        for obsolete in ('bifroest key generate', 'ssh-keygen',
                         'gateway-host-key.pub', 'fingerprint'):
            self.assertNotIn(obsolete, guide)
        self.assertIn("Accept SSH's host-key prompt with `yes`.", guide)

    def test_keycloak_ssh_and_browser_logins_are_separate_subsections(self):
        guide = KEYCLOAK.read_text()
        login = re.search(r'^## 4\. Log in[^\n]*\n(.*?)(?=^## |\Z)',
                          guide, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(login)
        sections = re.findall(r'^### ([^\n]+)\n(.*?)(?=^### |\Z)',
                              login[1], re.MULTILINE | re.DOTALL)
        self.assertEqual([heading for heading, _ in sections],
                         ['SSH {: #ssh-login }',
                          'Browser {: #browser-login }'])
        ssh, browser = [body for _, body in sections]
        self.assertEqual(
            re.findall(r'^```(\w+)\n(.*?)^```', ssh, re.MULTILINE | re.DOTALL),
            [('shell', 'ssh -p 2222 demo@127.0.0.1\n')],
        )
        self.assertNotIn('http://localhost:8081/#Keycloak', ssh)
        self.assertIn('http://localhost:8081/#Keycloak', browser)
        self.assertIn('**OIDC**', browser)
        self.assertNotIn('```', browser)
        for body in (ssh, browser):
            for credential in ('alice-demo-only', 'bob-demo-only'):
                self.assertIn(credential, body)

    def test_keycloak_starts_directly_with_a_readonly_import_directory_and_loopback_port(self):
        shells = []
        for language, body in keycloak_code_blocks():
            continuation = {'bash': '\\\n', 'powershell': '`\n'}.get(language)
            if continuation is None:
                continue
            commands = re.findall(r'^docker run .+$', body.replace(continuation, ''), re.MULTILINE)
            for command in commands:
                shells.append(language)
                args = shlex.split(command)
                self.assertIn('-it', args)
                self.assertIn('--rm', args)
                self.assertNotIn('-d', args)
                self.assertNotIn('--detach', args)
                self.assertEqual(args[args.index('--name') + 1], 'bifroest-keycloak-demo')
                self.assertEqual(args[args.index('--publish') + 1], '127.0.0.1:8080:8080')
                self.assertEqual(args[args.index('--volume') + 1],
                                 '$PWD/import:/opt/keycloak/data/import:ro')
                self.assertIn('KC_BOOTSTRAP_ADMIN_USERNAME=admin', args)
                self.assertIn('KC_BOOTSTRAP_ADMIN_PASSWORD=local-demo-admin-only', args)
                self.assertEqual(args[-4:], ['quay.io/keycloak/keycloak:26.8.2', 'start-dev',
                                            '--import-realm', '--hostname=http://localhost:8080'])
                self.assertNotIn('--privileged', args)
                self.assertNotIn('--network', args)
        self.assertEqual(shells, ['bash', 'powershell'])
        self.assertIn('`docker` with `podman`', KEYCLOAK.read_text())

    def test_keycloak_downloads_the_two_example_files_in_both_shells(self):
        downloads = []
        base = '<<asset_url("", True)>>contrib/examples/keycloak/'
        for language, body in keycloak_code_blocks():
            if language not in ('bash', 'powershell') or 'company-realm.json' not in body:
                continue
            continuation = {'bash': '\\\n', 'powershell': '`\n'}[language]
            body = body.replace(continuation, '')
            commands = re.findall(r'^(?:curl|Invoke-WebRequest) .+$', body, re.MULTILINE)
            paths = re.findall(re.escape('"' + base) + r'([^"]+)"', body)
            self.assertEqual(paths, ['configuration.yaml', 'import/company-realm.json'])
            self.assertEqual(len(commands), len(paths))
            for command, path in zip(commands, paths):
                args = shlex.split(command.replace(base, 'https://example.org/'))
                option = '-o' if language == 'bash' else '-OutFile'
                self.assertEqual(args[args.index(option) + 1], path)
                self.assertIn(f'https://example.org/{path}', args)
                self.assertTrue((EXAMPLE / path).is_file())
            downloads.append(language)
        self.assertEqual(downloads, ['bash', 'powershell'])

    def test_keycloak_non_download_code_lines_fit_without_horizontal_scrolling(self):
        for language, body in keycloak_code_blocks():
            for line in body.splitlines():
                # Direct download URLs are intentionally kept on one line.
                if (language in ('bash', 'powershell')
                        and re.match(r'^(curl|Invoke-WebRequest) ', line)
                        and '<<asset_url("", True)>>' in line):
                    continue
                snippet = re.fullmatch(r'--8<-- "([^"]+)"', line)
                if snippet:
                    lines = (ROOT / snippet[1]).read_text().splitlines()
                else:
                    lines = [
                        line.replace('<<asset_url("", True)>>',
                                     f'https://raw.githubusercontent.com/engity-com/bifroest/{ref}/')
                        for ref in ('main', 'v1.0.0', 'v1.2.3-beta1')
                    ]
                for rendered in lines:
                    with self.subTest(language=language, line=rendered):
                        self.assertLessEqual(len(rendered), 75)

    def test_keycloak_guide_has_a_short_intro_and_linked_prerequisites(self):
        guide = KEYCLOAK.read_text()
        intro = guide.split('# SSH SSO with Keycloak and OIDC\n', 1)[1]
        intro = intro.split('## What you need', 1)[0]
        self.assertLessEqual(len(intro.split()), 40)
        for link in (
            'https://docs.docker.com/engine/install/',
            'https://www.docker.com/products/docker-desktop/',
            'https://podman.io/docs/installation',
            'https://podman-desktop.io/downloads',
            '../../setup/distribution.md#archive-matrix',
        ):
            self.assertIn(f']({link})', guide)
        for obsolete in ('!!! warning', '!!! danger', '```nu', 'Nushell',
                         'docker stop', 'docker start', 'docker rm'):
            self.assertNotIn(obsolete, guide)
        self.assertIn('**Ctrl+C**', guide)

    def test_keycloak_client_and_bifroest_configuration_agree(self):
        realm = json.loads((EXAMPLE / 'import/company-realm.json').read_text())
        conf = yaml.safe_load((EXAMPLE / 'configuration.yaml').read_text())
        self.assertEqual(realm['realm'], 'company')
        self.assertTrue(realm['enabled'])
        self.assertEqual(realm['sslRequired'], 'none')
        self.assertFalse(realm['registrationAllowed'])
        self.assertEqual(len(realm['clients']), 1)
        self.assertEqual(len(conf['flows']), 1)
        client, flow = realm['clients'][0], conf['flows'][0]
        auth = flow['authorization']
        self.assertEqual(auth['type'], 'oidcAuthorizationCode')
        self.assertEqual(auth['issuer'], f"http://localhost:8080/realms/{realm['realm']}")
        self.assertEqual(auth['clientId'], client['clientId'])
        self.assertEqual(auth['clientSecret'], client['secret'])
        self.assertEqual(client['secret'], 'local-demo-client-secret')
        self.assertEqual(client['protocol'], 'openid-connect')
        self.assertEqual(client['clientAuthenticatorType'], 'client-secret')
        self.assertFalse(client['publicClient'])
        self.assertFalse(client['fullScopeAllowed'])
        self.assertTrue(client['standardFlowEnabled'])
        for flag in ('directAccessGrantsEnabled', 'implicitFlowEnabled', 'serviceAccountsEnabled'):
            self.assertFalse(client[flag])
        self.assertEqual(client['attributes']['pkce.code.challenge.method'], 'S256')
        self.assertEqual(client['attributes']['oauth2.device.authorization.grant.enabled'], 'false')
        self.assertEqual(client['attributes']['use.refresh.tokens'], 'true')
        self.assertEqual(client['redirectUris'], ['http://localhost:8081/login/callback'])
        self.assertEqual(client['webOrigins'], [])
        self.assertEqual(auth['scopes'], ['openid', 'profile', 'email'])
        self.assertEqual(set(auth['scopes']) - {'openid'}, set(client['defaultClientScopes']))
        self.assertTrue(auth['retrieveIdToken'])
        self.assertTrue(auth['allowLoopbackHttp'])
        self.assertTrue(conf['http']['allowLoopbackHttp'])
        self.assertIsNone(conf['http']['tls'])
        self.assertEqual(conf['http']['addresses'], ['127.0.0.1:8081'])
        self.assertEqual(conf['http']['domains'], ['localhost'])
        self.assertEqual(conf['ssh']['addresses'], ['127.0.0.1:2222'])
        self.assertEqual(conf['session']['storage'], './state/sessions')
        env = flow['environment']
        self.assertEqual(env['type'], 'dummy')
        self.assertEqual(env['banner'], 'OIDC login successful.\n')
        self.assertNotIn('address', env)
        self.assertNotIn('identityFiles', env)
        self.assertNotIn('knownHostsFile', env)
        self.assertEqual(flow['discoverAsSlug'], 'Keycloak')

    def test_keycloak_id_token_group_mapper_and_test_users_match_the_access_rule(self):
        realm = json.loads((EXAMPLE / 'import/company-realm.json').read_text())
        conf = yaml.safe_load((EXAMPLE / 'configuration.yaml').read_text())
        self.assertEqual(realm['groups'], [{'name': 'bifroest-ssh'}])
        self.assertEqual(realm.get('defaultGroups', []), [])
        mapper, = realm['clients'][0]['protocolMappers']
        self.assertEqual(mapper['protocolMapper'], 'oidc-group-membership-mapper')
        self.assertEqual(mapper['config'], {
            'claim.name': 'groups', 'full.path': 'true', 'id.token.claim': 'true',
            'access.token.claim': 'false', 'userinfo.token.claim': 'false',
        })
        self.assertEqual(conf['flows'][0]['environment']['loginAllowed'],
                         '{{ has "/bifroest-ssh" .authorization.idToken.groups }}')
        users = {user['username']: user for user in realm['users']}
        self.assertEqual(set(users), {'alice', 'bob'})
        self.assertEqual(users['alice']['groups'], ['/bifroest-ssh'])
        self.assertEqual(users['bob']['groups'], [])
        for name, user in users.items():
            self.assertTrue(user['enabled'])
            self.assertTrue(user['emailVerified'])
            self.assertEqual(user['credentials'], [
                {'type': 'password', 'value': f'{name}-demo-only', 'temporary': False},
            ])

    def test_keycloak_example_needs_no_compose_or_ssh_target(self):
        for obsolete in ('compose.yaml', 'Dockerfile.target', '.dockerignore'):
            self.assertFalse((EXAMPLE / obsolete).exists())
        guide = KEYCLOAK.read_text()
        self.assertNotIn('docker compose', guide)
        self.assertNotIn('target-key', guide)
        self.assertNotIn('2223', guide)
        self.assertIn('ssh -p 2222 demo@127.0.0.1', guide)
