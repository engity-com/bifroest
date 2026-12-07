from pathlib import Path
from unittest import TestCase


ROOT = Path(__file__).resolve().parents[1]


class SourceBuildInstructionsTest(TestCase):
    def test_user_guide_is_an_installation_guide_not_a_ci_design_document(self):
        page = (ROOT / 'docs/setup/source-builds.md').read_text()
        quickstart = (ROOT / 'source-bundle.md').read_text()
        self.assertIn('--8<-- "source-bundle.md:build"', page)
        self.assertIn('--8<-- "source-bundle.md:requirements"', page)
        self.assertIn('toc_depth: 3', page)
        for heading in ['# Building Bifröst from source', '## Download',
                        '## Build a development checkout', '## Next steps']:
            self.assertIn(heading, page)
        for heading in ['## Requirements', '## Build a release', '## Select another target']:
            self.assertIn(heading, quickstart)
        self.assertLess(len(page.splitlines()), 130)
        for detail in ['GOCACHE', 'BIFROEST_TEST_', 'LicenseRef-', 'source-bundle.json',
                       'TarExcludes', '7z x -so', 'awk ', '[regex]', 'try {', 'finally',
                       'Push-Location', 'set -eu']:
            self.assertNotIn(detail, page)
        for step in ['1. **Open a terminal', '2. **Build', '3. **Check the result']:
            self.assertIn(step, quickstart)
        self.assertIn('<<source_downloads()>>', page)
        self.assertNotIn('[table above]', page)
        for heading in ['### Linux', '### macOS', '### Windows (PowerShell)']:
            self.assertIn(heading, page)
        self.assertNotIn('bifroest-source/source', quickstart)
        self.assertIn('https://bifroest.engity.org/setup/source-builds/#download', quickstart)

    def test_offline_quickstart_uses_the_root_scripts_and_pinned_tools(self):
        page = (ROOT / 'source-bundle.md').read_text()
        catalog = {}
        for line in (ROOT / 'mise.tools.yaml').read_text().splitlines():
            if line.startswith('tool_version_'):
                key, value = line.split(':', 1)
                catalog[key.removeprefix('tool_version_')] = value.strip().strip('"')
        for tool, name, url in [
            ('Go', 'go', 'https://go.dev/dl/'),
            ('Bun', 'bun', 'https://bun.sh/docs/installation'),
            ('go-licenses', 'go_licenses', 'https://github.com/google/go-licenses'),
        ]:
            self.assertIn(f'| [{tool}]({url}) | `{catalog[name]}` |', page)
        for command in ['./build.sh', 'build.cmd', r'.\build.ps1', '--os linux --arch amd64']:
            self.assertIn(command, page)
        self.assertNotIn('mise run', page)
        self.assertLess(len(page.splitlines()), 70)

    def test_build_scripts_are_materialized_only_in_source_bundles(self):
        for name in ['build.sh', 'build.cmd', 'build.ps1']:
            with self.subTest(script=name):
                template = ROOT / 'cmd/source-bundle/templates' / name
                self.assertTrue(template.is_file())
                if (ROOT / 'source-bundle.json').is_file():
                    self.assertEqual(template.read_bytes(), (ROOT / name).read_bytes())
                else:
                    self.assertFalse((ROOT / name).exists())
        page = (ROOT / 'docs/setup/source-builds.md').read_text()
        self.assertIn('added only to release bundles', page)
        self.assertIn('mise run build:go:binary:single', page)

    def test_contributing_guidelines_do_not_explain_offline_builds(self):
        for name in ['CONTRIBUTING.md', 'docs/community/contributing.md']:
            page = (ROOT / name).read_text()
            self.assertNotIn('Source bundles and single builds', page)
            self.assertNotIn('source-builds.md', page)

    def test_native_platforms_link_to_the_shared_source_build_guide(self):
        for platform in ['linux', 'macos', 'windows']:
            with self.subTest(platform=platform):
                page = (ROOT / f'docs/setup/{platform}.md').read_text()
                section = page.split('## Install from source {: #install-from-source}\n', 1)[1]
                section = section.split('\n## ', 1)[0]
                self.assertIn('[Building Bifröst from source](source-builds.md)', section)
                self.assertNotIn('```', section)
