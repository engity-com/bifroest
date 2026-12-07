import copy
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from xml.etree import ElementTree

import jinja2
import markdown
from material.extensions.emoji import to_svg, twemoji


ROOT = Path(__file__).resolve().parents[1]
SVG = '{http://www.w3.org/2000/svg}'


class MacroEnvironment:
    def __init__(self):
        self.macros = {}
        files = SimpleNamespace(get_file_from_path=lambda name: SimpleNamespace(src_path=name))
        self.variables = SimpleNamespace(files=files)
        self.page = SimpleNamespace(file=SimpleNamespace(src_path='setup/index.md'))

    def macro(self, function):
        self.macros[function.__name__] = function
        return function


def rendered_table(source):
    return ElementTree.fromstring(markdown.markdown(
        source, extensions=['extra', 'pymdownx.emoji'],
        extension_configs={'pymdownx.emoji': {'emoji_index': twemoji, 'emoji_generator': to_svg}},
    ))


class DocsDistributionTest(TestCase):
    def setUp(self):
        environment = patch.dict(os.environ, {
            'VERSION': '1.2.3-beta1',
            'RELEASE_MANIFEST_FILE': '',
            'RELEASE_ASSETS_FILE': '',
        })
        environment.start()
        self.addCleanup(environment.stop)
        self.module = run_path(str(ROOT / 'docs/.theme/marcos/main.py'))
        self.environment = MacroEnvironment()
        self.module['define_env'](self.environment)
        self.macros = self.environment.macros
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def manifest(self, schema=2):
        manifest = self.module['fallback_release_manifest']()
        manifest['schemaVersion'] = schema
        if schema == 1:
            manifest.pop('sourceBundle', None)
        names = set()
        for variant in manifest['variants']:
            if schema == 1:
                # Historical manifests predate the optional MSI and PKG artifacts.
                variant.pop('installer', None)
                variant['sboms'].pop('installer', None)
                variant['notice'] = variant['archive'].rsplit('.', 1)[0] + '.third-party-notices.txt'
                names.add(variant['notice'])
            names.add(variant['archive'])
            if variant.get('installer'):
                names.add(variant['installer'])
            for subject in variant['sboms'].values():
                names.update(subject.values())
        if manifest.get('sourceBundle'):
            names.add(manifest['sourceBundle'])
        manifest['assets'] = [{'name': name} for name in sorted(names)]
        return manifest

    def write_manifest(self, manifest, published=None):
        filename = self.directory / 'manifest.json'
        filename.write_text(json.dumps(manifest), encoding='utf-8')
        os.environ['RELEASE_MANIFEST_FILE'] = str(filename)
        if published is None:
            published = {a['name'] for a in manifest['assets']} | {manifest['manifestAsset'], manifest['checksumAsset']}
        inventory = self.directory / 'assets.txt'
        inventory.write_text('\n'.join(sorted(published)), encoding='utf-8')
        os.environ['RELEASE_ASSETS_FILE'] = str(inventory)

    def render_page(self, filename):
        page = (ROOT / 'docs' / filename).read_text(encoding='utf-8')
        return self.render_source(page)

    def render_source(self, source, macros=None):
        return jinja2.Environment(
            variable_start_string='<<', variable_end_string='>>',
            block_start_string='<%', block_end_string='%>', undefined=jinja2.StrictUndefined,
        ).from_string(source).render(**(self.macros if macros is None else macros))

    def test_manifest_without_notice_assets_matches_the_published_inventory(self):
        manifest = self.manifest()
        self.write_manifest(manifest)
        self.assertEqual(manifest, self.module['load_release_manifest']())
        self.assertEqual(14, len(manifest['variants']))
        self.assertEqual(75, len(manifest['assets']))
        self.assertFalse(any('notice' in variant for variant in manifest['variants']))

    def test_published_v1_manifests_remain_readable_without_inventing_msi_or_notice_downloads(self):
        manifest = self.manifest(schema=1)
        self.write_manifest(manifest)
        self.assertEqual(manifest, self.module['load_release_manifest']())
        table = ''.join(self.macros['compliance_matrix'](packaging=p) for p in ['archive', 'image'])
        self.assertNotIn('.msi', table)
        self.assertNotIn('.pkg', table)
        self.assertNotIn('.third-party-notices.txt', table)
        for variant in manifest['variants']:
            self.assertIn('/v1.2.3-beta1/' + variant['archive'], table)
            for subject in variant['sboms'].values():
                for name in subject.values():
                    self.assertIn('/v1.2.3-beta1/' + name, table)

    def test_downloads_use_manifest_names_and_the_exact_release_tag(self):
        manifest = self.manifest()
        variant = manifest['variants'][0]
        previous = variant['archive']
        variant['archive'] = 'custom-archive-name.tgz'
        next(a for a in manifest['assets'] if a['name'] == previous)['name'] = variant['archive']
        self.write_manifest(manifest)
        table = self.macros['download_matrix']()
        root = rendered_table(table)
        rows = [row for row in root.findall('./tbody/tr') if row.find('td/code') is not None]
        self.assertEqual(['Architecture', 'Linux', 'macOS', 'Windows'],
                         [cell.text for cell in root.findall('./thead/tr/th')])
        self.assertEqual(['386', 'amd64', 'armv6', 'armv7', 'arm64', 'riscv64'],
                         [row.find('td/code').text for row in rows])
        urls = []
        for row in rows:
            arch = row.find('td/code').text
            for cell, target_os in zip(row.findall('td')[1:], ['linux', 'darwin', 'windows']):
                halves = cell.findall('./span/span[@class="distribution-edition"]')
                self.assertEqual(['generic', 'extended'], [half.attrib['data-edition'] for half in halves])
                self.assertIsNotNone(cell.find(f'./span/{SVG}svg[@data-icon="separator.svg"]'))
                for half in halves:
                    edition = half.attrib['data-edition']
                    variant = next((v for v in manifest['variants']
                                    if (v['os'], v['architecture'], v['edition']) == (target_os, arch, edition)), {})
                    expected = [variant[key] for key in ('installer', 'archive') if variant.get(key)]
                    links = half.findall('a')
                    self.assertEqual(expected, [link.attrib['href'].rsplit('/', 1)[-1] for link in links])
                    for link in links:
                        self.assertEqual(link.attrib['title'], link.attrib['aria-label'])
                        self.assertRegex(link.attrib['title'],
                                         r'^Download Bifröst (Generic|Extended) (MSI installer|PKG installer|ZIP package|TGZ package) for (Linux|macOS|Windows) ' + arch + '$')
                        icon = link.find(SVG + 'svg')
                        self.assertIsNone(icon.find(SVG + 'title'))
                        self.assertEqual('true', icon.attrib['aria-hidden'])
                        self.assertEqual('currentColor', icon.attrib['fill'])
                        self.assertIsNone(icon.find(SVG + 'style'))
                        urls.append(link.attrib['href'])
                    if not expected:
                        marker = half.find('span[@data-supported="none"]')
                        self.assertEqual(
                            f'Bifröst is not available as {edition.title()} edition on {self.module["Os"](target_os).display_name} {arch}',
                            marker.attrib['title'],
                        )
                        self.assertEqual(marker.attrib['title'], marker.attrib['aria-label'])
                        self.assertIsNone(marker.find('.//' + SVG + 'title'))
                        self.assertEqual('true', marker.find(SVG + 'svg').attrib['aria-hidden'])
                    children = list(half)
                    icons = [child if child.tag == SVG + 'svg' else child.find(SVG + 'svg') for child in children]
                    self.assertEqual(32 if target_os in ('windows', 'darwin') else 16, sum(int(icon.attrib['width']) for icon in icons))
                    padding = lambda icon: int(icon.attrib['width']) if icon.attrib['data-icon'] == 'empty.svg' else 0
                    self.assertEqual(padding(icons[0]), padding(icons[-1]))
        expected_urls = {
            'https://github.com/engity-com/bifroest/releases/download/v1.2.3-beta1/' + variant[key]
            for variant in manifest['variants'] for key in ('installer', 'archive') if variant.get(key)
        }
        self.assertEqual(18, len(urls))
        self.assertEqual(expected_urls, set(urls))
        for forbidden in ('/latest/', '.spdx.json', '.cdx.json', 'SPDX', '.github.svg', 'align="middle"', 'ns0:'):
            self.assertNotIn(forbidden, table)

    def test_downloads_can_be_filtered_by_operating_system(self):
        root = rendered_table(self.macros['download_matrix'](os='darwin'))
        self.assertEqual(3, len(root.findall('./tbody/tr')))
        self.assertEqual(5, len(root.findall('.//a')))
        self.assertNotIn('bifroest-linux-', ElementTree.tostring(root, encoding='unicode'))
        self.assertEqual(self.macros['download_matrix'](), self.macros['compatibility_matrix'](packaging='archive', downloads=True))
        with self.assertRaisesRegex(ValueError, 'archive packaging'):
            self.macros['compatibility_matrix'](packaging='image', downloads=True)

    def test_local_preview_without_manifest_shows_pkg_before_tgz_for_both_macos_architectures(self):
        self.assertEqual('', os.environ['RELEASE_MANIFEST_FILE'])
        self.assertEqual('', os.environ['RELEASE_ASSETS_FILE'])
        # Exercise the production fallback, not an enriched synthetic manifest.
        root = rendered_table(self.macros['download_matrix']())
        rows = {row.find('td/code').text: row for row in root.findall('./tbody/tr') if row.find('td/code') is not None}
        for arch in ['amd64', 'arm64']:
            with self.subTest(architecture=arch):
                cell = rows[arch].findall('td')[2]
                links = cell.findall('.//a')
                self.assertEqual(
                    [f'bifroest-darwin-{arch}-generic.pkg', f'bifroest-darwin-{arch}-generic.tgz'],
                    [link.attrib['href'].rsplit('/', 1)[-1] for link in links],
                )
                self.assertEqual('pkg.svg', links[0].find(SVG + 'svg').attrib['data-icon'])
        root = rendered_table(self.macros['package_downloads']('darwin'))
        self.assertEqual(4, len(root.findall('./tbody/tr')))
        urls = [link.attrib['href'] for link in root.findall('.//a')]
        for arch in ['amd64', 'arm64']:
            for suffix in ['.pkg', '.pkg.spdx.json', '.pkg.cdx.json', '.tgz', '.tgz.spdx.json', '.tgz.cdx.json']:
                self.assertTrue(any(url.endswith(f'/bifroest-darwin-{arch}-generic{suffix}') for url in urls))

    def test_native_macos_pkg_has_its_own_download_and_sbom_row(self):
        manifest = self.manifest()
        self.write_manifest(manifest)
        root = rendered_table(self.macros['package_downloads']('darwin'))
        self.assertEqual(4, len(root.findall('./tbody/tr')))
        for arch in ['amd64', 'arm64']:
            variant = next(v for v in manifest['variants'] if v['os'] == 'darwin' and v['architecture'] == arch)
            name = variant['installer']
            link = next(a for a in root.findall('.//a') if a.attrib['href'].endswith('/' + name))
            self.assertEqual(f'Download Bifröst Generic PKG installer for macOS {arch}', link.attrib['title'])
            self.assertEqual('pkg.svg', link.find(SVG + 'svg').attrib['data-icon'])
            self.assertIn(name + '.spdx.json', ElementTree.tostring(root, encoding='unicode'))
            self.assertIn(name + '.cdx.json', ElementTree.tostring(root, encoding='unicode'))
        variant['installer'] = variant['installer'].removesuffix('.pkg') + '.msi'
        manifest['assets'].append({'name': variant['installer']})
        self.write_manifest(manifest)
        with self.assertRaisesRegex(Exception, 'invalid installer format'):
            self.module['load_release_manifest']()

    def test_package_details_keep_each_installer_and_archive_sboms_separate(self):
        manifest = self.manifest()
        self.write_manifest(manifest)
        for target_os in ['windows', 'linux', 'darwin']:
            root = rendered_table(self.macros['package_downloads'](target_os))
            self.assertEqual(['Architecture', 'Edition', 'Download', 'SBOM'],
                             [cell.text for cell in root.findall('./thead/tr/th')])
            rows = root.findall('./tbody/tr')
            self.assertEqual({'windows': 4, 'linux': 10, 'darwin': 4}[target_os], len(rows))
            for row in rows:
                cells = row.findall('td')
                if len(cells) == 4:
                    arch, edition, download, sbom = cells
                else:
                    self.assertEqual(2, len(cells))
                    download, sbom = cells
                variant = next(v for v in manifest['variants']
                               if (v['os'], v['architecture'], v['edition']) == (target_os, arch.find('code').text, edition.text.lower()))
                subject = 'installer' if download.find('a').attrib['href'].endswith(('.msi', '.pkg')) else 'archive'
                if subject == 'installer':
                    format = 'MSI installer' if target_os == 'windows' else 'PKG installer'
                else:
                    format = 'ZIP package' if target_os == 'windows' else 'TGZ package'
                description = f'Bifröst {edition.text} {format} for {self.module["Os"](target_os).display_name} {arch.find("code").text}'
                self.assertTrue(download.find('a').attrib['href'].endswith('/' + variant[subject]))
                self.assertEqual('Download ' + description, download.find('a').attrib['title'])
                links = sbom.findall('./span[@class="distribution-sboms"]/a')
                self.assertEqual(2, len(links))
                for link, key, format in zip(links, ['spdx', 'cycloneDx'], ['SPDX', 'CycloneDX']):
                    self.assertTrue(link.attrib['href'].endswith('/' + variant['sboms'][subject][key]))
                    self.assertEqual(f'Download {format} SBOM for {description}', link.attrib['title'])
                    self.assertIsNotNone(link.find(SVG + 'svg'))
                if target_os in ('windows', 'darwin'):
                    self.assertEqual('2', arch.attrib['rowspan'])
                    self.assertEqual('2', edition.attrib['rowspan'])

    def test_image_details_group_both_sbom_formats_in_one_column(self):
        manifest = self.manifest()
        self.write_manifest(manifest)
        root = rendered_table(self.macros['image_downloads']())
        self.assertEqual(['Platform', 'Architecture', 'Edition', 'Image reference', 'SBOM'],
                         [cell.text for cell in root.findall('./thead/tr/th')])
        variants = [v for v in manifest['variants'] if v.get('image')]
        for row, variant in zip(root.findall('./tbody/tr'), variants):
            self.assertEqual(5, len(row.findall('td')))
            links = row.findall('./td[last()]/span[@class="distribution-sboms"]/a')
            self.assertEqual(
                [variant['sboms']['image'][key] for key in ['spdx', 'cycloneDx']],
                [link.attrib['href'].rsplit('/', 1)[-1] for link in links],
            )

    def test_inline_icons_leave_tooltips_and_accessible_names_to_the_wrapper(self):
        for macro in ['download_matrix', 'package_downloads', 'image_downloads', 'source_downloads']:
            with self.subTest(macro=macro):
                root = rendered_table(self.macros[macro]())
                for icon in root.findall('.//' + SVG + 'svg'):
                    self.assertIsNone(icon.find(SVG + 'title'))
                    self.assertNotIn('title', icon.attrib)
                    self.assertNotIn('aria-label', icon.attrib)
                    self.assertEqual('true', icon.attrib['aria-hidden'])
                for wrapper in root.iter():
                    if 'title' in wrapper.attrib:
                        self.assertEqual(wrapper.attrib['title'], wrapper.attrib['aria-label'])
                        self.assertIsNone(wrapper.find('.//*[@title]'))

    def test_every_artifact_remains_available_on_a_detail_table(self):
        manifest = self.manifest()
        self.write_manifest(manifest)
        downloads = []
        references = []
        for macro in ['package_downloads', 'image_downloads', 'source_downloads']:
            root = rendered_table(self.macros[macro]())
            for link in root.findall('.//a'):
                if 'data-reference' in link.attrib:
                    references.append(link.attrib['data-reference'])
                    self.assertIn('navigator.clipboard.writeText', link.attrib['onclick'])
                elif not link.attrib['href'].endswith('/' + manifest['checksumAsset']):
                    downloads.append(link.attrib['href'].rsplit('/', 1)[-1])
        self.assertEqual(10, len(references))
        self.assertCountEqual([asset['name'] for asset in manifest['assets']], downloads)

    def test_image_reference_buttons_preserve_immutable_platform_digests(self):
        manifest = self.manifest()
        variant = next(v for v in manifest['variants'] if v['os'] == 'linux' and v['architecture'] == 'amd64' and v['edition'] == 'extended')
        digest = 'sha256:' + 'a' * 64
        variant['image']['platformDigest'] = digest
        variant['image']['platformReference'] = 'ghcr.io/engity-com/bifroest@' + digest
        self.write_manifest(manifest)
        root = rendered_table(self.macros['image_downloads']())
        reference = variant['image']['tag'] + '@' + digest
        button = next(link for link in root.findall('.//a') if link.attrib.get('data-reference') == reference)
        self.assertEqual(reference, button.find('code').text)
        self.assertEqual('Copy the image reference for Bifröst Extended container image for Linux amd64', button.attrib['title'])
        self.assertEqual('https://github.com/engity-com/bifroest/pkgs/container/bifroest?tag=extended-1.2.3-beta1', button.attrib['href'])
        with self.assertRaises(ValueError):
            self.macros['compliance_matrix'](packaging='unknown')

    def test_distribution_tables_use_consistent_platform_names(self):
        for packaging, downloads in [(None, False), ('image', False), ('archive', False), ('archive', True)]:
            with self.subTest(packaging=packaging, downloads=downloads):
                root = rendered_table(self.macros['compatibility_matrix'](packaging=packaging, downloads=downloads))
                self.assertEqual(
                    ['Architecture', 'Linux', 'macOS', 'Windows'],
                    [''.join(cell.itertext()).strip() for cell in root.findall('./thead/tr')[0]],
                )
                self.assertEqual('386', root.find('./tbody/tr/td/code').text)

    def test_friendly_platform_names_link_to_detail_pages(self):
        self.assertIn('[macOS]', self.macros['dist']('darwin'))
        self.assertIn('macos.md)', self.macros['dist']('darwin'))
        self.assertIn('[macOS Generic]', self.macros['dist']('darwin', 'generic'))
        self.assertIn('macos.md#generic)', self.macros['dist']('darwin', 'generic'))
        self.assertIn('macOS', self.macros['compatibility'](True, 'generic', 'darwin'))
        self.assertNotIn('darwin', self.macros['compatibility'](True, 'generic', 'darwin'))
        self.assertEqual('darwin', self.module['Os'].darwin.value)

    def test_unavailable_support_markers_are_not_links(self):
        root = rendered_table(self.macros['compatibility_matrix'](packaging='image'))
        parents = {child: parent for parent in root.iter() for child in parent}
        markers = [node for node in root.iter() if node.attrib.get('data-supported') == 'none']
        self.assertTrue(markers)
        for marker in markers:
            while marker in parents:
                marker = parents[marker]
                self.assertNotEqual('a', marker.tag)

    def test_compatibility_editions_are_single_line_markdown_table_cells(self):
        for target_os in [None, 'linux', 'darwin', 'windows']:
            for generic in [True, False, None]:
                for extended in [True, False, None]:
                    with self.subTest(os=target_os, generic=generic, extended=extended):
                        cell = self.macros['compatibility_editions'](generic, extended, target_os)
                        self.assertNotRegex(cell, r'[\r\n|]')
                        root = rendered_table('| Editions |\n| --- |\n| ' + cell + ' |')
                        self.assertEqual(1, len(root.findall('./tbody/tr')))
                        markers = root.findall('.//*[@data-supported]')
                        self.assertEqual(
                            [{True: 'true', False: 'false', None: 'none'}[value] for value in [generic, extended]],
                            [marker.attrib['data-supported'] for marker in markers],
                        )
                        links = root.findall('.//a')
                        expected_editions = [edition for edition, value in [('generic', generic), ('extended', extended)]
                                             if target_os is not None and value is not None]
                        self.assertEqual(expected_editions, [link.attrib['href'].rsplit('#', 1)[-1] for link in links])
                        self.assertEqual(1, len(root.findall(f'.//{SVG}svg[@data-icon="separator.svg"]')))

    def test_all_reference_compatibility_tables_keep_their_rows_and_columns(self):
        checked = set()
        for filename in sorted((ROOT / 'docs').rglob('*.md')):
            source = filename.read_text(encoding='utf-8')
            for table in re.findall(r'(?m)(?:^\|[^\n]*(?:\n|$))+', source):
                if '<<compatibility_editions(' not in table:
                    continue
                relative = filename.relative_to(ROOT / 'docs').as_posix()
                with self.subTest(page=relative):
                    self.environment.page.file.src_path = relative
                    root = rendered_table(self.render_source(table))
                    lines = table.splitlines()
                    column_count = len(lines[0].strip('|').split('|'))
                    self.assertEqual(column_count, len(root.findall('./thead/tr/th')))
                    rows = root.findall('./tbody/tr')
                    self.assertEqual(len(lines) - 2, len(rows))
                    for row, line in zip(rows, lines[2:]):
                        cells = row.findall('td')
                        self.assertEqual(column_count, len(cells))
                        for cell, original in zip(cells, line.strip('|').split('|')):
                            if '<<compatibility_editions(' in original:
                                self.assertEqual(2, len(cell.findall('.//*[@data-supported]')))
                                self.assertEqual(1, len(cell.findall(f'./{SVG}svg[@data-icon="separator.svg"]')))
                    checked.add(relative)
        self.assertIn('reference/connection/ssh.md', checked)
        self.assertIn('reference/authorization/local.md', checked)
        self.assertGreater(len(checked), 10)

    def test_cli_availability_keeps_platform_and_invocation_tables_intact(self):
        for linux in [True, False]:
            with self.subTest(linux=linux):
                source = self.macros['cli_availability'](linux=linux, remote=True)
                root = ElementTree.fromstring('<article>' + markdown.markdown(
                    source, extensions=['extra', 'pymdownx.emoji'],
                    extension_configs={'pymdownx.emoji': {'emoji_index': twemoji, 'emoji_generator': to_svg}},
                ) + '</article>')
                tables = root.findall('table')
                self.assertEqual(2, len(tables))
                for table in tables:
                    self.assertEqual(3, len(table.findall('./thead/tr/th')))
                    self.assertEqual(1, len(table.findall('./tbody/tr')))
                    self.assertEqual(3, len(table.findall('./tbody/tr/td')))
                self.assertEqual(6, len(tables[0].findall('.//*[@data-supported]')))
                self.assertEqual(3, len(tables[0].findall(f'.//{SVG}svg[@data-icon="separator.svg"]')))
                self.assertEqual(3, len(tables[1].findall('.//*[@data-supported]')))

    def test_release_links_use_the_tag_route_and_keep_latest_working(self):
        self.assertEqual('https://github.com/engity-com/bifroest/releases/tag/v1.2.3-beta1', self.macros['release_url']())
        self.assertEqual('https://github.com/engity-com/bifroest/releases/latest', self.macros['release_url']('latest'))

    def test_inventory_still_rejects_missing_and_unexpected_downloads(self):
        for schema in [1, 2]:
            manifest = self.manifest(schema)
            published = {a['name'] for a in manifest['assets']} | {manifest['manifestAsset'], manifest['checksumAsset']}
            for name in [manifest['variants'][0]['archive'], manifest['variants'][0]['sboms']['archive']['spdx']]:
                with self.subTest(schema=schema, missing=name):
                    self.write_manifest(manifest, published - {name})
                    with self.assertRaisesRegex(Exception, 'release is missing assets'):
                        self.module['load_release_manifest']()
            with self.subTest(schema=schema, unexpected=True):
                self.write_manifest(manifest, published | {'unexpected-notice.txt'})
                with self.assertRaisesRegex(Exception, 'release has unexpected assets'):
                    self.module['load_release_manifest']()

    def test_variant_and_sbom_validation_is_not_relaxed(self):
        original = self.manifest()
        for failure in ['missing archive', 'missing SBOM', 'duplicate variant', 'unknown asset', 'wrong version', 'wrong schema',
                        'missing installer asset', 'missing installer SBOM', 'installer SBOM without package', 'invalid installer platform']:
            with self.subTest(failure=failure):
                manifest = copy.deepcopy(original)
                windows = next(v for v in manifest['variants'] if v['os'] == 'windows' and v.get('installer'))
                if failure == 'missing archive':
                    del manifest['variants'][0]['archive']
                elif failure == 'missing SBOM':
                    del manifest['variants'][0]['sboms']['archive']['spdx']
                elif failure == 'duplicate variant':
                    manifest['variants'].append(manifest['variants'][0])
                elif failure == 'unknown asset':
                    manifest['variants'][0]['archive'] = 'missing.tgz'
                elif failure == 'wrong version':
                    manifest['version'] = 'v9.9.9'
                elif failure == 'wrong schema':
                    manifest['schemaVersion'] = 99
                elif failure == 'missing installer asset':
                    manifest['assets'] = [a for a in manifest['assets'] if a['name'] != windows['installer']]
                elif failure == 'missing installer SBOM':
                    del windows['sboms']['installer']
                elif failure == 'installer SBOM without package':
                    del windows['installer']
                else:
                    manifest['variants'][0]['installer'] = windows['installer']
                    manifest['variants'][0]['sboms']['installer'] = windows['sboms']['installer']
                self.write_manifest(manifest)
                with self.assertRaises(Exception):
                    self.module['load_release_manifest']()

    def test_legacy_releases_without_msi_do_not_gain_msi_downloads(self):
        manifest = self.manifest(schema=1)
        self.write_manifest(manifest)
        table = self.macros['download_matrix']()
        self.assertNotIn('.msi', table)
        self.assertNotIn('.pkg', table)
        self.assertNotIn('empty.svg', table)
        self.assertNotIn('MSI installer', self.macros['package_downloads']('windows'))
        self.assertNotIn('PKG installer', self.macros['package_downloads']('darwin'))

    def test_legacy_v2_releases_with_msi_but_without_pkg_do_not_gain_pkg_downloads(self):
        manifest = self.manifest()
        removed = set()
        for variant in manifest['variants']:
            if variant['os'] == 'darwin':
                removed.add(variant.pop('installer'))
                removed.update(variant['sboms'].pop('installer').values())
        manifest['assets'] = [a for a in manifest['assets'] if a['name'] not in removed]
        self.write_manifest(manifest)
        self.assertEqual(manifest, self.module['load_release_manifest']())
        self.assertNotIn('.pkg', self.macros['download_matrix']())
        self.assertIn('.msi', self.macros['download_matrix']())
        table = self.macros['package_downloads']('darwin')
        self.assertNotIn('PKG installer', table)
        self.assertEqual(2, len(rendered_table(table).findall('./tbody/tr')))

    def test_installation_overview_combines_downloads_and_platform_guides(self):
        page = (ROOT / 'docs/setup/index.md').read_text(encoding='utf-8')
        self.assertIn('<<download_matrix()>>', page)
        self.assertIn('## Choose your installation', page)
        self.assertNotIn('<<compliance_matrix', page)
        navigation = (ROOT / 'mkdocs.yml').read_text()
        for name in ['windows', 'linux', 'macos', 'docker', 'kubernetes']:
            self.assertIn('](' + name + '.md', page)
            self.assertEqual(1, navigation.count('setup/' + name + '.md'))
        self.assertEqual(1, navigation.count('setup/index.md'))
        self.assertNotIn('setup/distribution/', navigation)
        self.assertNotIn('setup/on-host.md', navigation)
        self.assertNotIn('setup/in-docker.md', navigation)
        self.assertNotIn('setup/in-kubernetes.md', navigation)
        self.assertIn('[GitHub Actions](github-actions.md)', page)
        self.assertIn('add the executable to `PATH`', page)
        self.assertIn('PKG on macOS', page)
        self.assertIn('MSI on Windows', page)

    def test_native_host_guides_explain_the_installer_and_portable_choices(self):
        for filename, installer, archive in [('windows', 'MSI', 'ZIP'), ('macos', 'PKG', 'TGZ')]:
            with self.subTest(platform=filename):
                page = (ROOT / f'docs/setup/{filename}.md').read_text()
                self.assertIn(f'## Choose {installer} or {archive}', page)
                self.assertIn(f'**{installer} installer**', page)
                self.assertIn(f'## {installer} installation', page)
                self.assertIn(f'## Manual {archive} installation', page)

    def test_platform_guides_include_both_packages_and_installation(self):
        for name, target_os in [('windows', 'windows'), ('linux', 'linux'), ('macos', 'darwin')]:
            with self.subTest(platform=name):
                page = (ROOT / f'docs/setup/{name}.md').read_text()
                self.assertIn(f'<<package_downloads("{target_os}")>>', page)
                self.assertIn('service install' if name != 'linux' else 'systemctl enable --now', page)
                self.assertIn('contrib/configurations/on-host.yaml', page)
                self.assertIn('Port 22 must be free', page)

    def test_installer_internals_are_absent_from_public_documentation(self):
        forbidden = ['bifroest package', '.internal setup', '--prepare-environment', 'reference/cli/package/']
        for filename in [ROOT / 'mkdocs.yml', *sorted((ROOT / 'docs').rglob('*.md'))]:
            with self.subTest(page=str(filename.relative_to(ROOT))):
                source = filename.read_text()
                for value in forbidden:
                    self.assertNotIn(value, source)
        self.assertFalse(any((ROOT / 'docs/reference/cli/package').glob('*.md')))
        source = (ROOT / 'docs/setup/macos.md').read_text()
        self.assertIn('sudo /Library/Engity/Bifroest/uninstall', source)
        self.assertIn('"$HOME/Library/Engity/Bifroest/uninstall"', source)
        conclusion = (ROOT / 'contrib/packages/macos/Conclusion.html').read_text()
        for value in forbidden:
            self.assertNotIn(value, conclusion)
        self.assertIn('uninstall</code> script', conclusion)

    def test_host_guides_group_editions_and_render_numbered_installation_steps(self):
        for name in ['linux', 'windows', 'macos']:
            with self.subTest(platform=name):
                source = self.render_page(f'setup/{name}.md')
                source = re.sub(r'^---\n.*?\n---\n', '', source, count=1, flags=re.DOTALL)
                root = ElementTree.fromstring('<article>' + markdown.markdown(
                    source, extensions=['extra', 'toc', 'pymdownx.superfences'],
                ) + '</article>')
                editions = root.find('./h2[@id="editions"]')
                self.assertIsNotNone(editions)
                self.assertEqual('Generic', root.find('./h3[@id="generic"]').text)
                self.assertEqual('Extended', root.find('./h3[@id="extended"]').text)
                children = list(root)
                section_ids = {
                    'windows': ['msi-installation', 'manual-zip-installation'],
                    'macos': ['installation', 'manual-tgz-installation'],
                    'linux': ['installation'],
                }[name]
                for section_id in section_ids:
                    heading = root.find(f'./h2[@id="{section_id}"]')
                    self.assertIsNotNone(heading)
                    contents = children[children.index(heading) + 1:]
                    next_heading = next((i for i, node in enumerate(contents) if node.tag == 'h2'), len(contents))
                    steps = [node for node in contents[:next_heading] if node.tag == 'ol']
                    self.assertEqual(1, len(steps), section_id)
                    self.assertGreaterEqual(len(steps[0].findall('li')), 5)
                    if section_id != 'msi-installation':
                        self.assertTrue(steps[0].findall('.//pre'), section_id)
                    if name == 'macos' and section_id == 'installation':
                        self.assertEqual(
                            ['updates-and-removal', 'unattended-installation'],
                            [node.attrib['id'] for node in contents[:next_heading] if node.tag == 'h3'],
                        )

    def test_download_tables_use_only_the_theme_scroll_container(self):
        for filename in ['index', 'windows', 'linux', 'macos', 'docker', 'kubernetes', 'source-builds']:
            self.assertNotIn('distribution-scroll', (ROOT / f'docs/setup/{filename}.md').read_text())
        self.assertNotIn('.distribution-scroll', (ROOT / 'docs/assets/extra.css').read_text())

    def test_rendered_examples_select_the_documentation_release(self):
        docker = self.render_page('setup/docker.md')
        helm = self.render_page('setup/kubernetes.md')
        self.assertIn('docker pull ghcr.io/engity-com/bifroest:generic-1.2.3-beta1', docker)
        self.assertIn('docker pull ghcr.io/engity-com/bifroest:extended-1.2.3-beta1', docker)
        self.assertIn('helm pull oci://ghcr.io/engity-com/bifroest --version 1.2.3-beta1', helm)
        self.assertNotIn('--version latest', helm)
        self.assertNotIn('releases/latest/download', docker + helm)

    def test_container_commands_also_accept_a_version_with_leading_v(self):
        with patch.dict(os.environ, {'VERSION': 'v1.2.3-beta1'}):
            module = run_path(str(ROOT / 'docs/.theme/marcos/main.py'))
            environment = MacroEnvironment()
            module['define_env'](environment)
            self.assertEqual('ghcr.io/engity-com/bifroest:generic-1.2.3-beta1',
                             environment.macros['container_image_uri']('generic*'))

    def test_chart_download_is_published_only_when_present_in_the_manifest(self):
        manifest = self.manifest()
        self.write_manifest(manifest)
        self.assertNotIn('/download/', self.macros['helm_chart_download']())
        manifest['chart'] = {'version': '1.2.3-beta1', 'asset': 'bifroest-1.2.3-beta1.tgz'}
        manifest['assets'].append({'name': manifest['chart']['asset']})
        self.write_manifest(manifest)
        self.assertIn('/download/v1.2.3-beta1/bifroest-1.2.3-beta1.tgz', self.macros['helm_chart_download']())
        manifest['chart']['version'] = '1.2.4'
        self.write_manifest(manifest)
        with self.assertRaisesRegex(Exception, 'chart version'):
            self.module['load_release_manifest']()

    def test_source_download_links_and_commands_use_the_manifest_asset_and_release_checksum(self):
        manifest = self.manifest()
        previous = manifest['sourceBundle']
        manifest['sourceBundle'] = 'bifroest-custom-source-bundle.tzst'
        next(asset for asset in manifest['assets'] if asset['name'] == previous)['name'] = manifest['sourceBundle']
        manifest['checksumAsset'] = 'custom-checksums.txt'
        self.write_manifest(manifest)
        root = rendered_table(self.macros['source_downloads']())
        self.assertEqual('p', root.tag)
        links = root.findall('.//a')
        self.assertEqual([
            'https://github.com/engity-com/bifroest/releases/download/v1.2.3-beta1/bifroest-custom-source-bundle.tzst',
            'https://github.com/engity-com/bifroest/releases/download/v1.2.3-beta1/custom-checksums.txt',
        ], [link.attrib['href'] for link in links])
        self.assertEqual('the source archive', links[0].text)
        self.assertEqual("the release's SHA-256 checksums", links[1].text)
        page = self.render_page('setup/source-builds.md')
        self.assertNotIn('<table', page)
        self.assertNotIn('<<bundle.', page)
        for link in links:
            self.assertIn("'" + link.attrib['href'] + "'", page)
        self.assertEqual(3, page.count("archive = '" + manifest['sourceBundle'] + "'") +
                         page.count("archive='" + manifest['sourceBundle'] + "'"))

    def test_download_matrix_has_one_universal_source_bundle_row(self):
        manifest = self.manifest()
        self.write_manifest(manifest)
        for target_os, columns in [(None, 3), ('linux', 1), ('darwin', 1), ('windows', 1)]:
            with self.subTest(platform=target_os):
                root = rendered_table(self.macros['download_matrix'](target_os))
                rows = root.findall('./tbody/tr[@data-kind="source-bundle"]')
                self.assertEqual(1, len(rows))
                row = rows[0]
                self.assertEqual('Source', row.find('th').text)
                self.assertEqual(str(columns), row.find('td').attrib['colspan'])
                self.assertEqual(1, len(row.findall('.//a')))
                download = row.find('.//a')
                self.assertTrue(download.attrib['href'].endswith('/' + manifest['sourceBundle']))
                self.assertIn('all platforms', download.attrib['aria-label'])
                self.assertEqual('source.svg', download.find(SVG + 'svg').attrib['data-icon'])

    def source_command_fixture(self):
        if not shutil.which('zstd'):
            self.skipTest('zstd is required to exercise source archive extraction')
        manifest = self.manifest()
        self.write_manifest(manifest)
        archive = self.directory / manifest['sourceBundle']
        tar = self.directory / 'fixture.tar'
        content = b'verified source contents\n'
        with tarfile.open(tar, 'w') as stream:
            member = tarfile.TarInfo('verified-source.txt')
            member.size = len(content)
            stream.addfile(member, io.BytesIO(content))
        subprocess.run(['zstd', '-q', str(tar), '-o', str(archive)], check=True)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        checksums = self.directory / 'fixture-checksums.txt'
        checksums.write_text(f'{"f" * 64}  unrelated-release-asset.zip\n{digest}  {archive.name}\n')
        environment = dict(os.environ, BIFROEST_TEST_ARCHIVE=str(archive),
                           BIFROEST_TEST_CHECKSUMS=str(checksums))
        commands = re.findall(r'```(?:sh|powershell)\n(.*?)```',
                              self.render_page('setup/source-builds.md'), re.DOTALL)
        self.assertEqual(3, len(commands))
        return commands, environment, checksums

    def run_source_command_cases(self, commands, environment, checksums, invoke):
        original = checksums.read_text()
        for case in ['valid', 'mismatch', 'missing', 'download-failed', 'existing-directory']:
            with self.subTest(case=case):
                directory = self.directory / ('caller with spaces-' + case)
                directory.mkdir()
                bundle_directory = directory / 'bifroest-source'
                checksums.write_text(original)
                if case == 'mismatch':
                    lines = original.splitlines()
                    lines[-1] = '0' * 64 + lines[-1][64:]
                    checksums.write_text('\n'.join(lines) + '\n')
                elif case == 'missing':
                    checksums.write_text(original.splitlines()[0] + '\n')
                elif case == 'existing-directory':
                    bundle_directory.mkdir()
                    (bundle_directory / 'keep.txt').write_text('existing user data')
                result = invoke(commands, directory, dict(environment, BIFROEST_TEST_DOWNLOAD_FAIL=str(
                    int(case == 'download-failed'))))
                extracted = bundle_directory / 'source/verified-source.txt'
                if case == 'valid':
                    self.assertEqual(0, result.returncode, result.stdout)
                    self.assertEqual('verified source contents\n', extracted.read_text())
                else:
                    self.assertNotEqual(0, result.returncode, result.stdout)
                    self.assertFalse((bundle_directory / 'source').exists(), result.stdout)
                if case == 'existing-directory':
                    self.assertEqual(['keep.txt'], sorted(p.name for p in bundle_directory.iterdir()))
                    self.assertEqual('existing user data', (bundle_directory / 'keep.txt').read_text())

    def check_posix_source_commands(self, platform, checksum_tool):
        for tool in ['sh', 'tar', checksum_tool]:
            if not shutil.which(tool):
                self.skipTest(f'{tool} is required for the {platform} command example')
        commands, environment, checksums = self.source_command_fixture()
        bin = self.directory / 'provided tools'
        bin.mkdir()
        curl = bin / 'curl'
        curl.write_text("""#!/bin/sh
set -eu
if [ "$BIFROEST_TEST_DOWNLOAD_FAIL" = 1 ]; then exit 22; fi
case "$3" in
    checksums.txt) cp "$BIFROEST_TEST_CHECKSUMS" "$3" ;;
    *) cp "$BIFROEST_TEST_ARCHIVE" "$3" ;;
esac
""")
        curl.chmod(0o755)
        environment['PATH'] = str(bin) + os.pathsep + environment['PATH']
        self.run_source_command_cases(commands[platform], environment, checksums,
                                      lambda script, cwd, env: subprocess.run(
                                          ['sh', '-c', script], cwd=cwd, env=env, text=True,
                                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30))

    def test_linux_source_commands_verify_and_extract_or_fail_closed(self):
        self.check_posix_source_commands(0, 'sha256sum')

    def test_macos_source_commands_verify_and_extract_or_fail_closed(self):
        self.check_posix_source_commands(1, 'shasum')

    def test_powershell_source_commands_verify_and_extract_or_fail_closed(self):
        powershell = shutil.which('pwsh') or (shutil.which('powershell.exe') if os.name == 'nt' else None)
        sevenzip = shutil.which('7zz') or shutil.which('7z')
        if not powershell or not sevenzip:
            self.skipTest('native PowerShell and 7-Zip are required for the Windows example')
        probe = subprocess.run([powershell, '-NoLogo', '-NoProfile', '-Command', 'exit 0'],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        if probe.returncode:
            self.skipTest('native PowerShell is not configured')
        commands, environment, checksums = self.source_command_fixture()
        environment['BIFROEST_TEST_7ZIP'] = sevenzip
        prefix = """
function Invoke-WebRequest {
    param([switch]$UseBasicParsing, [string]$Uri, [string]$OutFile)
    if ($env:BIFROEST_TEST_DOWNLOAD_FAIL -eq '1') { throw 'Simulated download failure' }
    $source = if ($OutFile -eq 'checksums.txt') { $env:BIFROEST_TEST_CHECKSUMS } else { $env:BIFROEST_TEST_ARCHIVE }
    Copy-Item -LiteralPath $source -Destination $OutFile
}
function 7z { & $env:BIFROEST_TEST_7ZIP @args }
$before = (Get-Location).Path
try {
"""
        script = self.directory / 'download example.ps1'
        script.write_text(prefix + commands[2] + """
}
finally {
    if ((Get-Location).Path -cne $before) { throw 'Caller directory was not restored' }
}
""")
        self.run_source_command_cases(commands[2], environment, checksums,
                                      lambda _, cwd, env: subprocess.run(
                                          [powershell, '-NoLogo', '-NoProfile', '-File', str(script)],
                                          cwd=cwd, env=env, text=True, stdout=subprocess.PIPE,
                                          stderr=subprocess.STDOUT, timeout=30))

    def test_source_download_inventory_rejects_missing_or_invalid_assets(self):
        for invalid in [None, '', '../bundle.tzst', 'bifroest-v1.2.3-source-bundle.zip', 42]:
            with self.subTest(asset=invalid):
                manifest = self.manifest()
                manifest['sourceBundle'] = invalid
                self.write_manifest(manifest)
                with self.assertRaisesRegex(Exception, 'invalid source bundle'):
                    self.macros['source_downloads']()
        manifest = self.manifest()
        manifest['assets'] = [asset for asset in manifest['assets'] if asset['name'] != manifest['sourceBundle']]
        self.write_manifest(manifest)
        with self.assertRaisesRegex(Exception, 'unknown assets'):
            self.macros['source_downloads']()
        manifest = self.manifest()
        published = {asset['name'] for asset in manifest['assets']} | {manifest['manifestAsset'], manifest['checksumAsset']}
        self.write_manifest(manifest, published - {manifest['sourceBundle']})
        with self.assertRaisesRegex(Exception, 'release is missing assets'):
            self.macros['source_downloads']()

    def test_legacy_releases_without_source_bundles_do_not_gain_source_downloads(self):
        for schema in [1, 2]:
            with self.subTest(schema=schema):
                manifest = self.manifest(schema)
                name = manifest.pop('sourceBundle', None)
                manifest['assets'] = [asset for asset in manifest['assets'] if asset['name'] != name]
                self.write_manifest(manifest)
                page = self.render_page('setup/source-builds.md')
                self.assertIn('No source bundle is published for this release.', page)
                self.assertNotIn('.tzst', page)
                self.assertNotIn('data-kind="source_downloads"', page)
                self.assertNotIn('### Linux', page)
                self.assertNotIn('data-kind="source-bundle"', self.macros['download_matrix']())

    def test_source_download_preview_handles_versioned_and_latest_pages(self):
        table = self.macros['source_downloads']()
        self.assertIn('/download/v1.2.3-beta1/bifroest-v1.2.3-beta1-source-bundle.tzst', table)
        with patch.dict(os.environ, {'VERSION': ''}):
            module = run_path(str(ROOT / 'docs/.theme/marcos/main.py'))
            environment = MacroEnvironment()
            module['define_env'](environment)
            table = environment.macros['source_downloads']()
            self.assertIn('Choose a release', table)
            self.assertIn('(https://github.com/engity-com/bifroest/releases/latest)', table)
            self.assertNotIn('bifroest-latest-source-bundle', table)
            preview = self.render_source((ROOT / 'docs/setup/source-builds.md').read_text(), environment.macros)
            self.assertNotIn('### Linux', preview)
            manifest = self.manifest()
            self.write_manifest(manifest)
            table = environment.macros['source_downloads']()
            self.assertIn('/latest/download/bifroest-v1.2.3-beta1-source-bundle.tzst', table)

    def test_windows_guide_distinguishes_msi_and_manual_service_ownership(self):
        page = (ROOT / 'docs/setup/windows.md').read_text()
        for text in ['Only for me', 'For all users', 'leave it disabled', 'program files only',
                     'engity-bifroest', 'Windows Settings', 'configuration.yaml', '%LOCALAPPDATA%']:
            self.assertIn(text, page)
        self.assertIn('Do not use these service-install/remove commands for an MSI-managed installation',
                       page)

    def test_contributing_guidelines_are_aligned(self):
        root = (ROOT / 'CONTRIBUTING.md').read_text(encoding='utf-8')
        guide = (ROOT / 'docs/community/contributing.md').read_text(encoding='utf-8')
        guide = re.sub(r'^---\n.*?\n---\n', '', guide, count=1, flags=re.DOTALL)
        guide = guide.replace('<<asset_link("CLA.md", "Contributor License Agreement")>>', '[Contributor License Agreement](CLA.md)')
        guide = guide.replace('(../setup/', '(docs/setup/')
        self.assertEqual(root.strip(), guide.strip())

    def test_release_process_addresses_contributors_not_release_operators(self):
        for filename in ['CONTRIBUTING.md', 'docs/community/contributing.md']:
            with self.subTest(filename=filename):
                text = (ROOT / filename).read_text(encoding='utf-8')
                release = text.split('### Release process\n', 1)[1]
                self.assertIn('maintainers decide', release)
                self.assertIn('with your PR', release)
                self.assertIn('You do not need to create release tags', release)
                self.assertIn('https://github.com/engity-com/bifroest/releases', release)
                for instruction in ['#### Creation', '#### Validation', 'vX.Y.Z', 'release train', '```', 'mise run', 'https://echocat.org']:
                    self.assertNotIn(instruction, text)
