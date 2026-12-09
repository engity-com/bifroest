from pathlib import Path
import re
from unittest import TestCase

import yaml


ROOT = Path(__file__).resolve().parents[1]


class DistributionBuildTest(TestCase):
    def setUp(self):
        self.jobs = yaml.safe_load((ROOT / '.github/workflows/build.yml').read_text())['jobs']

    def test_minimum_comes_only_from_go_mod_and_has_no_test_suite(self):
        job = self.jobs['build-minimum-go']
        self.assertEqual(['source-bundle', 'browser'], job['needs'])
        self.assertEqual('local', job['env']['GOTOOLCHAIN'])
        self.assertEqual('1', job['env']['BIFROEST_SKIP_TOOL_VERSION_CHECKS'])
        setup = next(step for step in job['steps'] if step.get('uses', '').startswith('actions/setup-go@'))
        self.assertEqual('go.mod', setup['with']['go-version-file'])
        self.assertNotIn('go-version', setup['with'])
        commands = '\n'.join(step.get('run', '') for step in job['steps'])
        self.assertNotRegex(commands, r'\bgo test\b|\bbun\b')
        self.assertIn('./build.sh --edition extended', commands)
        self.assertIn('CGO_ENABLED=0 go build', commands)
        self.assertIn('build-minimum-go', self.jobs['package']['needs'])
        self.assertIn('BUILD_MINIMUM_GO_RESULT', self.jobs['package']['steps'][0]['env'])

    def test_webui_source_is_derived_in_the_existing_browser_job(self):
        steps = self.jobs['browser']['steps']
        build = next(i for i, step in enumerate(steps) if 'run build:web' in step.get('run', ''))
        prepare = next(i for i, step in enumerate(steps)
                       if step.get('run') == 'mise run build:source-with-webui-bundle')
        self.assertGreater(prepare, build)
        uploads = [step for step in steps if step.get('with', {}).get('archive') is False]
        self.assertEqual(1, len(uploads))
        self.assertIn('steps.webui-source.outputs.filename', uploads[0]['with']['path'])
        self.assertIn('BIFROEST_SOURCE_WITH_WEBUI_BUNDLE_SHA256', self.jobs['assemble']['env'])
        self.assertIn('BIFROEST_SOURCE_WITH_WEBUI_BUNDLE_SHA256', self.jobs['package']['env'])

    def test_prepared_source_archive_path_is_resolved_on_the_assembly_step(self):
        job = self.jobs['assemble']
        key = 'BIFROEST_SOURCE_WITH_WEBUI_BUNDLE_ARCHIVE'
        self.assertNotIn(key, job['env'], 'runner.temp is not available in job-level env')
        download = next(step for step in job['steps']
                        if step.get('name') == 'Download exact prepared WebUI source bundle')
        prepare = next(step for step in job['steps'] if step.get('id') == 'prepare')
        self.assertEqual(download['with']['path'] + '/' + download['with']['name'], prepare['env'][key])
        self.assertEqual('mise run build:go:prepare-packages', prepare['run'])

    def test_workflow_job_environments_do_not_use_the_runner_context(self):
        for path in sorted((ROOT / '.github/workflows').glob('*.yml')):
            workflow = yaml.safe_load(path.read_text())
            for name, job in workflow.get('jobs', {}).items():
                for key, value in job.get('env', {}).items():
                    with self.subTest(workflow=path.name, job=name, variable=key):
                        self.assertNotRegex(str(value), r'\$\{\{[^}]*\brunner\s*[.\[]',
                                            'runner context is only available after the job starts')

    def test_new_dependencies_and_module_boundaries_have_the_same_minimum(self):
        module = (ROOT / 'go.mod').read_text()
        minimum = re.search(r'^go (\S+)$', module, re.M)[1]
        frontend = re.search(r'^go (\S+)$', (ROOT / 'web/go.mod').read_text(), re.M)[1]
        self.assertEqual(minimum, frontend)
        self.assertIn('github.com/echocat/cli4g v0.4.0', module)
        self.assertIn('github.com/engity-com/ssh-server-go v0.6.0', module)
        self.assertNotRegex(module, re.compile(r'^toolchain ', re.M),
                            'do not force the newer release toolchain downstream')
