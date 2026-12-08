from html.parser import HTMLParser
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from xml.etree import ElementTree

import yaml


ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / 'docs'
KEYCLOAK = 'guides/oidc/keycloak-oidc-ssh/'


class HeadMetadata(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.in_head = False
        self.in_title = False
        self.title = ''
        self.meta = {}
        self.links = {}
        self.feed(path.read_text(encoding='utf-8'))

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'head':
            self.in_head = True
        elif self.in_head:
            if tag == 'title':
                self.in_title = True
            elif tag == 'meta':
                for attribute in ('name', 'property'):
                    if attribute in attrs:
                        key = (attribute, attrs[attribute])
                        self.meta.setdefault(key, []).append(attrs.get('content'))
            elif tag == 'link':
                self.links.setdefault(attrs.get('rel'), []).append(attrs.get('href'))

    def handle_endtag(self, tag):
        if tag == 'head':
            self.in_head = False
        elif tag == 'title':
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title += data


def build_documentation(config_file, site_dir):
    result = subprocess.run(
        [sys.executable, '-m', 'mkdocs', 'build', '--clean',
         '--config-file', str(config_file), '--site-dir', str(site_dir)],
        cwd=ROOT, capture_output=True, text=True, encoding='utf-8', timeout=60,
    )
    if result.returncode:
        raise AssertionError(f'MkDocs build failed:\n{result.stdout}\n{result.stderr}')


class DocumentationMetadataTest(TestCase):
    def test_historical_v07_versions_are_confined_to_upgrade_notes(self):
        upgrade = DOCS / 'setup/upgrade.md'
        for page in DOCS.rglob('*.md'):
            if page != upgrade:
                with self.subTest(page=page.relative_to(DOCS)):
                    self.assertNotRegex(page.read_text(encoding='utf-8'), r'\bv?0\.7\.(?:\d+|x)\b')

    @classmethod
    def setUpClass(cls):
        temporary = TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.directory = Path(temporary.name)
        cls.site = cls.directory / 'site'
        cls.config = yaml.load((ROOT / 'mkdocs.yml').read_text(encoding='utf-8'), Loader=yaml.BaseLoader)
        build_documentation(ROOT / 'mkdocs.yml', cls.site)
        cls.keycloak = HeadMetadata(cls.site / KEYCLOAK / 'index.html')

        # Exercise the actual theme and hook with special characters and
        # page/site fallbacks, without changing any documentation sources.
        fixture = cls.directory / 'fixture'
        fixture.mkdir()
        cls.special_title = 'SSH "login" & <access>'
        cls.special_description = 'Use "Keycloak" & Bifröst <locally>.'
        cls.fallback_description = 'Site-wide fallback description.'
        pages = {
            'index.md': ({}, '# Fixture homepage'),
            'fallback.md': ({}, '# An *OIDC* example'),
            'empty.md': ({'description': ''}, '# Empty description'),
            'special.md': ({
                'title': cls.special_title,
                'description': cls.special_description,
                'meta': [{'name': 'custom:example', 'content': cls.special_description}],
            }, '# Special characters'),
        }
        for name, (metadata, body) in pages.items():
            source = f'---\n{yaml.safe_dump(metadata, allow_unicode=True)}---\n{body}\n'
            (fixture / name).write_text(source, encoding='utf-8')
        fixture_config = cls.directory / 'mkdocs.yml'
        fixture_config.write_text(yaml.safe_dump({
            'site_name': 'Fixture documentation',
            'site_description': cls.fallback_description,
            'site_url': 'https://example.org/v1.2.3/',
            'docs_dir': str(fixture),
            'theme': {'name': 'material', 'custom_dir': str(DOCS / '.theme')},
            'hooks': [str(DOCS / '.theme/hooks/main.py')],
            'extra': {'social_banner': 'assets/social-banner.png'},
            'plugins': [],
        }), encoding='utf-8')
        cls.fixture_site = cls.directory / 'fixture-site'
        build_documentation(fixture_config, cls.fixture_site)

    def test_keycloak_search_metadata_matches_the_source(self):
        source = (DOCS / 'guides/oidc/keycloak-oidc-ssh.md').read_text(encoding='utf-8')
        metadata = yaml.safe_load(source.split('---', 2)[1])
        self.assertEqual(self.keycloak.title, f"{metadata['title']} - {self.config['site_name']}")
        self.assertEqual(self.keycloak.meta.get(('name', 'description')),
                         [metadata['description']])
        for term in ('single sign-on', 'Keycloak', 'Bifröst', 'OpenID Connect',
                     'OIDC', 'Docker', 'Podman', 'group-based access'):
            self.assertIn(term, metadata['description'])
        self.assertNotIn('dummy', metadata['description'])

    def test_package_tabs_use_named_fragments_in_the_built_site(self):
        for platform, formats in [
            ('linux', ['deb', 'rpm', 'arch', 'apk', 'tgz']),
            ('macos', ['pkg', 'tgz']),
            ('windows', ['msi', 'zip']),
        ]:
            with self.subTest(platform=platform):
                page = (self.site / f'setup/{platform}/index.html').read_text(encoding='utf-8')
                anchors = ['package-' + format for format in formats]
                self.assertEqual(anchors, re.findall(r'\bid="(package-[^"]+)"', page))
                for anchor in anchors:
                    self.assertIn(f'for="{anchor}"', page)
                self.assertNotRegex(page, r'\bid="__tabbed_')

    def test_legacy_installation_pages_are_noindex_and_excluded_from_search(self):
        self.assertTrue((DOCS / 'setup/distribution.md').is_file())
        self.assertFalse(any((DOCS / 'setup/distribution').glob('*.md')))
        search_index = json.loads((self.site / 'search/search_index.json').read_text(encoding='utf-8'))
        locations = [entry['location'] for entry in search_index['docs']]
        for page in ['distribution', 'on-host', 'in-docker', 'in-kubernetes']:
            with self.subTest(page=page):
                head = HeadMetadata(self.site / f'setup/{page}/index.html')
                self.assertEqual(['noindex, follow'], head.meta.get(('name', 'robots')))
                self.assertFalse(any(location.startswith(f'setup/{page}/') for location in locations))

    def test_legacy_routes_resolve_to_real_pages_and_section_anchors(self):
        script = (DOCS / 'assets/legacy-redirects.js').read_text(encoding='utf-8')
        targets = set(re.findall(r"\['[^']*', '([^']+)'\]", script))
        self.assertTrue(targets)
        for target in targets:
            with self.subTest(target=target):
                path, _, fragment = target.partition('#')
                page = (self.site / 'setup' / path / 'index.html').read_text(encoding='utf-8')
                if fragment:
                    self.assertIn(f'id="{fragment}"', page)

    def test_sso_pages_have_individual_search_and_social_metadata(self):
        for page in ('reference/authorization/saml',
                     'guides/saml/index',
                     'guides/saml/google-saml-ssh',
                     'guides/saml/entra-id-saml-ssh',
                     'guides/oidc/entra-id-oidc-ssh'):
            with self.subTest(page=page):
                source = (DOCS / f'{page}.md').read_text(encoding='utf-8')
                metadata = yaml.safe_load(source.split('---', 2)[1])
                target = page[:-5] if page.endswith('index') else page + '/'
                head = HeadMetadata(self.site / target / 'index.html')
                self.assertEqual(head.title,
                                 f"{metadata['title']} - {self.config['site_name']}")
                self.assertEqual(head.meta.get(('name', 'description')),
                                 [metadata['description']])
                self.assertEqual(head.meta.get(('property', 'og:title')), [head.title])
                self.assertEqual(head.links.get('canonical'),
                                 [self.config['site_url'] + target])

    def test_saml_reference_renders_nested_properties_in_the_outline(self):
        page = (self.site / 'reference/authorization/saml/index.html').read_text(encoding='utf-8')
        headings = {
            anchor: int(level)
            for level, anchor in re.findall(r'<h([1-6])\b[^>]*\bid="([^"]+)"', page)
        }
        for anchor in ['idp-property-entityId', 'idp-property-ssoUrl',
                       'idp-property-signingCertificates', 'idp-property-wantAuthnRequestsSigned',
                       'subject-property-attribute', 'subject-property-nameFormat',
                       'attributes-property-groups', 'attributes-property-groupsNameFormat']:
            with self.subTest(anchor=anchor):
                self.assertEqual(4, headings[anchor])
                self.assertIn(f'href="#{anchor}"', page)
        for anchor in ['context', 'examples', 'compatibility']:
            self.assertEqual(2, headings[anchor])
        self.assertIn('href="../../context/authorization/#saml"', page)

    def test_keycloak_has_canonical_and_sitemap_urls(self):
        url = self.config['site_url'] + KEYCLOAK
        self.assertEqual(self.keycloak.links.get('canonical'), [url])
        self.assertEqual(self.keycloak.meta.get(('property', 'og:url')), [url])
        sitemap = ElementTree.parse(self.site / 'sitemap.xml')
        locations = [
            node.text for node in sitemap.findall('.//{http://www.sitemaps.org/schemas/sitemap/0.9}loc')
        ]
        self.assertIn(url, locations)
        self.assertNotIn('noindex', ' '.join(self.keycloak.meta.get(('name', 'robots'), [])))

    def test_keycloak_social_cards_have_an_absolute_image_and_metadata(self):
        image = self.config['site_url'] + self.config['extra']['social_banner']
        expected = {
            ('property', 'og:type'): 'article',
            ('property', 'og:locale'): 'en_US',
            ('property', 'og:image'): image,
            ('property', 'og:image:type'): 'image/png',
            ('property', 'og:image:width'): '1280',
            ('property', 'og:image:height'): '640',
            ('name', 'twitter:site'): '@ENGITY_com',
            ('name', 'twitter:card'): 'summary_large_image',
            ('name', 'twitter:image'): image,
        }
        for key, value in expected.items():
            with self.subTest(key=key):
                self.assertEqual(self.keycloak.meta.get(key), [value])
        self.assertTrue((self.site / self.config['extra']['social_banner']).is_file())

    def test_social_titles_and_descriptions_match_on_every_documentation_page(self):
        checked = 0
        for path in self.site.rglob('*.html'):
            head = HeadMetadata(path)
            if 'canonical' not in head.links:
                continue
            checked += 1
            with self.subTest(page=path.relative_to(self.site)):
                self.assertEqual(head.meta.get(('property', 'og:title')), [head.title])
                self.assertEqual(head.meta.get(('name', 'twitter:title')), [head.title])
                self.assertEqual(head.meta.get(('property', 'og:url')), head.links['canonical'])
                description = head.meta.get(('name', 'description'))
                self.assertEqual(head.meta.get(('property', 'og:description')), description)
                self.assertEqual(head.meta.get(('name', 'twitter:description')), description)
        self.assertGreater(checked, 1)

    def test_homepage_is_shared_as_a_website(self):
        head = HeadMetadata(self.site / 'index.html')
        self.assertEqual(head.meta.get(('property', 'og:type')), ['website'])
        self.assertEqual(head.meta.get(('property', 'og:title')), [head.title])
        fixture = HeadMetadata(self.fixture_site / 'index.html')
        self.assertEqual(fixture.meta.get(('property', 'og:title')), [fixture.title])
        self.assertEqual(fixture.title, 'Fixture documentation')

    def test_social_and_custom_metadata_escape_special_characters(self):
        head = HeadMetadata(self.fixture_site / 'special/index.html')
        self.assertEqual(head.meta.get(('property', 'og:title')),
                         [self.special_title + ' - Fixture documentation'])
        for key in (('property', 'og:description'), ('name', 'twitter:description'),
                    ('name', 'custom:example')):
            with self.subTest(key=key):
                self.assertEqual(head.meta.get(key), [self.special_description])

    def test_site_description_is_used_for_missing_or_empty_page_descriptions(self):
        for page in ('fallback', 'empty'):
            head = HeadMetadata(self.fixture_site / page / 'index.html')
            with self.subTest(page=page):
                for key in (('name', 'description'), ('property', 'og:description'),
                            ('name', 'twitter:description')):
                    self.assertEqual(head.meta.get(key), [self.fallback_description])
                self.assertEqual(head.meta.get(('property', 'og:title')), [head.title])
                self.assertEqual(head.meta.get(('property', 'og:url')),
                                 [f'https://example.org/v1.2.3/{page}/'])
                self.assertEqual(head.meta.get(('property', 'og:image')),
                                 ['https://example.org/v1.2.3/assets/social-banner.png'])
