import copy
import os

import test_docs_distribution as distribution


class DocsLinuxPackagesTest(distribution.DocsDistributionTest):
    def native_manifest(self):
        manifest = self.manifest()
        variant = next(v for v in manifest['variants']
                       if (v['os'], v['architecture'], v['edition']) == ('linux', 'amd64', 'extended'))
        return manifest, variant

    def test_local_preview_shows_all_linux_formats_and_their_own_sboms(self):
        self.assertEqual('', os.environ['RELEASE_MANIFEST_FILE'])
        self.assertEqual('', os.environ['RELEASE_ASSETS_FILE'])
        matrix = distribution.rendered_table(self.macros['download_matrix']())
        rows = {row.find('td/code').text: row for row in matrix.findall('./tbody/tr')
                if row.find('td/code') is not None}
        tables = {table.attrib['data-format']: table
                  for table in distribution.rendered_package_tables(self.macros['package_downloads']('linux'))}
        self.assertEqual(['deb', 'rpm', 'archlinux', 'apk', 'tgz'], list(tables))
        for table in tables.values():
            self.assertEqual(6, len(table.findall('./tbody/tr')))
        for variant in self.module['fallback_release_manifest']()['variants']:
            if variant['os'] != 'linux':
                continue
            with self.subTest(architecture=variant['architecture'], edition=variant['edition']):
                formats = [('deb', '.deb'), ('rpm', '.rpm'), ('archlinux', '.pkg.tar.zst')]
                if variant['edition'] == 'generic':
                    formats.append(('apk', '.apk'))
                formats.append(('tgz', '.tgz'))
                prefix = f'bifroest-linux-{variant["architecture"]}-{variant["edition"]}'
                cell = rows[variant['architecture']].findall('td')[1]
                half = cell.find(f'./span/span[@data-edition="{variant["edition"]}"]')
                links = half.findall('a')
                self.assertEqual(
                    [prefix + extension for _, extension in formats],
                    [link.attrib['href'].rsplit('/', 1)[-1] for link in links],
                )
                self.assertEqual(
                    [format + '.svg' for format, _ in formats],
                    [link.find(distribution.SVG + 'svg').attrib['data-icon'] for link in links],
                )
                for format, extension in formats:
                    name = prefix + extension
                    row = next(row for row in tables[format].findall('./tbody/tr')
                               if row.find('td/code').text == variant['architecture'])
                    half = row.find(f'./td[@data-kind="sboms"]/span/span[@data-edition="{variant["edition"]}"]')
                    self.assertEqual(
                        [name + '.spdx.json', name + '.cdx.json'],
                        [link.attrib['href'].rsplit('/', 1)[-1] for link in half.findall('a')],
                    )

    def test_explicit_older_manifest_does_not_gain_linux_packages(self):
        manifest = self.manifest()
        removed = set()
        for variant in manifest['variants']:
            for format in ('deb', 'rpm', 'archlinux', 'apk'):
                if variant.get(format):
                    removed.add(variant.pop(format))
                    removed.update(variant['sboms'].pop(format).values())
        manifest['assets'] = [asset for asset in manifest['assets'] if asset['name'] not in removed]
        self.write_manifest(manifest)
        self.assertEqual(manifest, self.module['load_release_manifest']())
        for macro in ('download_matrix', 'package_downloads'):
            table = self.macros[macro]('linux')
            for extension in ('.deb', '.rpm', '.pkg.tar.zst', '.apk'):
                self.assertNotIn(extension, table)
        table = distribution.rendered_table(self.macros['package_downloads']('linux'))
        self.assertEqual('tgz', table.attrib['data-format'])
        self.assertEqual(6, len(table.findall('./tbody/tr')))

    def test_native_downloads_are_manifest_owned_and_have_per_format_sboms(self):
        manifest, variant = self.native_manifest()
        self.write_manifest(manifest)
        table = self.macros['package_downloads']('linux')
        matrix = self.macros['download_matrix']()
        for format in ('deb', 'rpm', 'archlinux'):
            self.assertIn(variant[format], table)
            self.assertIn(variant[format], matrix)
            for name in variant['sboms'][format].values():
                self.assertIn(name, table)

    def test_missing_native_sbom_and_wrong_platform_are_rejected(self):
        original, _ = self.native_manifest()
        for malformed in ('missing sbom', 'wrong platform'):
            with self.subTest(malformed=malformed):
                manifest = copy.deepcopy(original)
                variant = next(v for v in manifest['variants'] if v.get('deb'))
                if malformed == 'missing sbom':
                    variant['sboms']['deb'].pop('cycloneDx')
                else:
                    windows = next(v for v in manifest['variants'] if v['os'] == 'windows')
                    windows['deb'] = variant.pop('deb')
                    windows['sboms']['deb'] = variant['sboms'].pop('deb')
                self.write_manifest(manifest)
                with self.assertRaises(Exception):
                    self.module['load_release_manifest']()

    def test_native_installation_documents_checksum_and_explicit_service_activation(self):
        page = self.render_page('setup/linux.md').split('## Native package installation', 1)[1]
        self.assertIn('sudo apt install ./bifroest-linux-amd64-extended.deb', page)
        self.assertIn('sudo dnf install ./bifroest-linux-amd64-extended.rpm', page)
        self.assertLess(page.index('sha256sum <file>'),
                        page.index('sudo apt install'))
        self.assertIn('do **not** enable, start or restart', page)
        self.assertIn('sudo pacman -U ./bifroest-linux-amd64-extended.pkg.tar.zst', page)
        self.assertIn('doas apk add --allow-untrusted ./bifroest-linux-amd64-generic.apk', page)
        self.assertIn('sudo bifroest service enable', page)
        self.assertIn('sudo bifroest service start', page)
        self.assertIn('On Alpine use `doas` instead of `sudo`', page)
        self.assertIn('Packages are unsigned', page)
        self.assertIn('keep repository signature checks enabled', page)

    def test_apk_is_available_only_for_generic_and_never_implicitly_added(self):
        manifest = self.manifest()
        variant = next(v for v in manifest['variants'] if v['os'] == 'linux' and v['edition'] == 'generic')
        name = variant.pop('apk')
        sboms = variant['sboms'].pop('apk')
        removed = {name, *sboms.values()}
        manifest['assets'] = [asset for asset in manifest['assets'] if asset['name'] not in removed]
        self.write_manifest(manifest)
        matrix = self.macros['download_matrix']()
        self.assertNotIn('/' + name, matrix)
        self.assertIn('.apk', matrix)
        variant['apk'] = name
        variant['sboms']['apk'] = sboms
        manifest['assets'].extend({'name': value} for value in [name, *variant['sboms']['apk'].values()])
        self.write_manifest(manifest)
        self.assertIn(name, self.macros['download_matrix']())
        extended = next(v for v in manifest['variants'] if v['os'] == 'linux' and v['edition'] == 'extended')
        extended['apk'] = variant.pop('apk')
        extended['sboms']['apk'] = variant['sboms'].pop('apk')
        self.write_manifest(manifest)
        with self.assertRaises(Exception):
            self.module['load_release_manifest']()

    def test_service_activation_is_documented_separately_on_all_platforms(self):
        install = self.render_page('reference/cli/service/install.md')
        self.assertIn('--enabled=false --start=false', install)
        self.assertIn('Installs the service, enables autostart and starts it by default.', install)
        for flag in ('serviceDirectory', 'serviceScope', 'serviceManager'):
            self.assertIn(flag, install)
        self.assertIn('Manual', install)
        for action, phrase in [('enable', 'It does not start or restart'),
                               ('disable', 'A running service keeps running')]:
            page = self.render_page(f'reference/cli/service/{action}.md')
            self.assertIn(phrase, page)
            for backend in ('systemd', 'OpenRC', 'Windows', 'macOS'):
                self.assertIn(backend, page)
