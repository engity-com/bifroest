from pathlib import Path
from unittest import TestCase
from xml.etree import ElementTree


ROOT = Path(__file__).resolve().parents[1]
ICONS = ROOT / 'docs/assets/downloads'
SVG = '{http://www.w3.org/2000/svg}'
PACKAGES = {
    'tgz.svg': ('TGZ', 'archive'),
    'zip.svg': ('ZIP', 'archive'),
    'msi.svg': ('MSI', 'package'),
    'pkg.svg': ('PKG', 'package'),
    'deb.svg': ('DEB', 'package'),
    'rpm.svg': ('RPM', 'package'),
    'archlinux.svg': ('Arch Linux', 'package'),
    'apk.svg': ('Alpine APK', 'package'),
}
SBOMS = {
    'spdx.svg': ('SPDX', 'SPDX'),
    'cyclonedx.svg': ('CDX', 'CycloneDX'),
}
LINKED_FILES = set(PACKAGES) | set(SBOMS) | {'source.svg', 'source-webui.svg'}
FILES = LINKED_FILES | {'unavailable.svg'}
VARIANTS = {
    '': ('black', 'white'),
    # GitHub's standard light/dark --fgColor-link values.
    '.github': ('#0969da', '#4493f8'),
}


class DownloadIconsTest(TestCase):
    def test_icons_are_accessible_self_contained_sixteen_pixel_images(self):
        expected = FILES | {f'{Path(filename).stem}.github.svg' for filename in LINKED_FILES}
        self.assertEqual(expected | {'empty.svg', 'separator.svg'},
                         {file.relative_to(ICONS).as_posix() for file in ICONS.rglob('*.svg')})
        allowed = {'svg', 'title', 'desc', 'style', 'g', 'path', 'circle'}
        for filename in sorted(expected):
            with self.subTest(icon=filename):
                root = ElementTree.parse(ICONS / filename).getroot()
                self.assertEqual(SVG + 'svg', root.tag)
                self.assertEqual('0 0 24 24', root.attrib['viewBox'])
                self.assertEqual('16', root.attrib['width'])
                self.assertEqual('16', root.attrib['height'])
                self.assertEqual('img', root.attrib['role'])
                self.assertEqual(root.find(SVG + 'title').text, root.attrib['aria-label'])
                self.assertTrue(root.find(SVG + 'desc').text)
                for element in root.iter():
                    self.assertIn(element.tag.removeprefix(SVG), allowed)
                    self.assertNotIn('id', element.attrib, 'repeated inline icons must not duplicate HTML IDs')
                    for name, value in element.attrib.items():
                        self.assertFalse(name.lower().startswith('on'))
                        self.assertNotIn('href', name.lower())
                        self.assertNotIn('url(', value.lower())
                        if name in ('fill', 'stroke'):
                            self.assertIn(value, ('none', 'currentColor'))

    def test_archives_and_installer_packages_have_distinct_material_symbols(self):
        for filename, (label, kind) in PACKAGES.items():
            with self.subTest(icon=filename):
                root = ElementTree.parse(ICONS / filename).getroot()
                self.assertIsNotNone(root.find(f'{SVG}g[@class="{kind}"]'))
                self.assertIsNone(root.find(f'{SVG}g[@class="inventory"]'))
                self.assertEqual(f'{label} {kind}', root.find(SVG + 'title').text)
                glyphs = 3 if filename in ('archlinux.svg', 'apk.svg') else len(label)
                self.assertEqual(glyphs, len(root.find(f'{SVG}g[@class="format"]')))
                if kind == 'archive':
                    self.assertIn('zipped folder', root.find(SVG + 'desc').text)

    def test_sboms_are_inventory_documents_not_signatures(self):
        for filename, (label, full_format) in SBOMS.items():
            with self.subTest(icon=filename):
                root = ElementTree.parse(ICONS / filename).getroot()
                self.assertIsNotNone(root.find(f'{SVG}g[@class="inventory"]'))
                self.assertIsNone(root.find(f'{SVG}g[@class="package"]'))
                self.assertIn(full_format, root.find(SVG + 'title').text)
                self.assertIn('SBOM', root.find(SVG + 'title').text)
                self.assertIn('software bill of materials', root.find(SVG + 'desc').text)
                self.assertEqual(len(label), len(root.find(f'{SVG}g[@class="format"]')))
        circle = ElementTree.parse(ICONS / 'unavailable.svg').getroot().find(SVG + 'circle')
        self.assertEqual('none', circle.attrib['fill'])

    def test_external_images_adapt_to_colour_scheme_without_overriding_inline_colour(self):
        # svg:root matches standalone SVG images, but not inline SVGs in an HTML page.
        for variant, (light, dark) in VARIANTS.items():
            expected = f'svg:root{{color:{light};}}@media(prefers-color-scheme:dark){{svg:root{{color:{dark};}}}}'
            files = LINKED_FILES if variant else FILES | {'separator.svg'}
            for filename in files:
                with self.subTest(variant=variant, icon=filename):
                    root = ElementTree.parse(ICONS / f'{Path(filename).stem}{variant}.svg').getroot()
                    self.assertEqual('currentColor', root.attrib['fill'])
                    self.assertNotIn('color', root.attrib)
                    styles = root.findall(SVG + 'style')
                    self.assertEqual(1, len(styles))
                    self.assertEqual(expected, ''.join(styles[0].text.split()))

    def test_source_bundle_has_code_brackets_and_vector_src_lettering(self):
        root = ElementTree.parse(ICONS / 'source.svg').getroot()
        self.assertEqual('SRC source bundle', root.find(SVG + 'title').text)
        self.assertIsNotNone(root.find(f'{SVG}g[@class="bundle"]'))
        self.assertEqual(3, len(root.find(f'{SVG}g[@class="format"]')))
        self.assertIn('code brackets', root.find(SVG + 'desc').text)

    def test_prepared_source_bundle_has_a_distinct_browser_and_web_lettering(self):
        complete = ElementTree.parse(ICONS / 'source.svg').getroot()
        prepared = ElementTree.parse(ICONS / 'source-webui.svg').getroot()
        self.assertEqual('WEB source bundle with prepared WebUI', prepared.find(SVG + 'title').text)
        self.assertIn('browser window', prepared.find(SVG + 'desc').text)
        self.assertEqual(3, len(prepared.find(f'{SVG}g[@class="format"]')))
        for kind in ['bundle', 'format']:
            self.assertNotEqual(ElementTree.tostring(complete.find(f'{SVG}g[@class="{kind}"]')),
                                ElementTree.tostring(prepared.find(f'{SVG}g[@class="{kind}"]')))

    def test_github_variants_change_only_external_image_colours(self):
        for filename in LINKED_FILES:
            with self.subTest(icon=filename):
                base = ElementTree.parse(ICONS / filename).getroot()
                github = ElementTree.parse(ICONS / f'{Path(filename).stem}.github.svg').getroot()
                base.remove(base.find(SVG + 'style'))
                github.remove(github.find(SVG + 'style'))
                self.assertEqual(ElementTree.tostring(base), ElementTree.tostring(github))

    def test_empty_placeholder_reserves_icon_space_without_visible_or_accessible_content(self):
        root = ElementTree.parse(ICONS / 'empty.svg').getroot()
        self.assertEqual(SVG + 'svg', root.tag)
        self.assertEqual({
            'width': '16',
            'height': '16',
            'viewBox': '0 0 24 24',
            'role': 'presentation',
            'aria-hidden': 'true',
            'focusable': 'false',
        }, root.attrib)
        self.assertEqual(0, len(root))
        self.assertIsNone(root.text)

    def test_separator_is_a_centered_vertical_line_with_horizontal_padding(self):
        root = ElementTree.parse(ICONS / 'separator.svg').getroot()
        self.assertEqual(SVG + 'svg', root.tag)
        self.assertEqual({
            'width': '16',
            'height': '16',
            'viewBox': '0 0 24 24',
            'fill': 'currentColor',
            'role': 'presentation',
            'aria-hidden': 'true',
            'focusable': 'false',
        }, root.attrib)
        self.assertEqual([SVG + 'style', SVG + 'path'], [child.tag for child in root])
        self.assertEqual({
            'd': 'M12 3v18',
            'fill': 'none',
            'stroke': 'currentColor',
            'stroke-width': '2',
            'stroke-linecap': 'round',
        }, root.find(SVG + 'path').attrib)
