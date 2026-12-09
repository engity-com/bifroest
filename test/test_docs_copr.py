from pathlib import Path
import re
import tomllib
from unittest import TestCase

import yaml


ROOT = Path(__file__).resolve().parents[1]


class CoprReleaseDocumentationTest(TestCase):
    def setUp(self):
        self.release = yaml.safe_load((ROOT / '.github/workflows/release.yml').read_text())
        self.build = yaml.safe_load((ROOT / '.github/workflows/build.yml').read_text())
        self.guide = (ROOT / 'contrib/packages/linux/COPR.md').read_text()

    def test_submission_is_opt_in_and_waits_for_the_existing_publication_gate(self):
        job = self.release['jobs']['copr']
        self.assertEqual(['evaluate', 'build', 'source-bundle'], job['needs'])
        self.assertEqual("${{ vars.COPR_ENABLED == 'true' && needs.build.result == 'success' }}", job['if'])
        self.assertEqual({'contents': 'read'}, job['permissions'])
        self.assertNotIn('continue-on-error', job)
        self.assertNotIn('always()', job['if'])
        self.assertEqual(False, job['concurrency']['cancel-in-progress'])
        for name in ['documentation', 'description']:
            self.assertNotIn('copr', self.release['jobs'][name]['needs'])

    def test_submission_uses_the_same_run_source_and_prepared_digest(self):
        job = self.release['jobs']['copr']
        extract = next(step for step in job['steps'] if step.get('uses') == './.github/actions/source-bundle')
        self.assertEqual('${{ needs.source-bundle.outputs.metadata }}', extract['with']['bundle'])
        self.assertEqual('backend', extract['with']['profile'])
        self.assertFalse(any(step.get('uses', '').startswith('actions/checkout@') for step in job['steps']))
        submit = job['steps'][-1]
        self.assertEqual('${{ needs.evaluate.outputs.release_tag }}', submit['env']['RELEASE_TAG'])
        self.assertEqual('${{ needs.evaluate.outputs.commit }}', submit['env']['RELEASE_REVISION'])
        self.assertEqual('${{ needs.build.outputs.source-with-webui-bundle-sha256 }}', submit['env']['SOURCE_SHA256'])
        # PyYAML's YAML 1.1 loader interprets the unquoted key "on" as True.
        outputs = self.build[True]['workflow_call']['outputs']
        self.assertEqual('${{ jobs.browser.outputs.webui-source-sha256 }}',
                         outputs['source-with-webui-bundle-sha256']['value'])
        self.assertIn('mise run release:copr', submit['run'])
        self.assertNotIn('--dry-run', submit['run'])

    def test_webhook_secret_is_scoped_to_the_final_submission_step(self):
        job = self.release['jobs']['copr']
        self.assertNotIn('COPR_WEBHOOK_URL', job.get('env', {}))
        for step in job['steps'][:-1]:
            self.assertNotIn('COPR_WEBHOOK_URL', step.get('env', {}))
        self.assertEqual('${{ secrets.COPR_WEBHOOK_URL }}', job['steps'][-1]['env']['COPR_WEBHOOK_URL'])
        self.assertNotIn('COPR_WEBHOOK_URL', self.release['jobs']['build']['secrets'])
        self.assertNotIn('COPR_WEBHOOK_URL', job['steps'][-1]['run'], 'do not embed the secret in shell arguments')

    def test_submission_uses_dedicated_environment_without_an_application_deployment(self):
        job = self.release['jobs']['copr']
        self.assertEqual({'name': 'copr', 'deployment': False}, job['environment'])
        self.assertIn("vars.COPR_ENABLED == 'true'", job['if'])
        for token in ['Settings → Environments', 'Environment secret', 'repository variable',
                      'not an environment variable', 'deployment: false',
                      'fallback outside the environment']:
            self.assertIn(token, self.guide)
        self.assertNotIn('Add repository secret **`COPR_WEBHOOK_URL`**', self.guide)

    def test_release_task_uses_the_existing_go_cli_and_small_tests_gate_publication(self):
        raw = (ROOT / 'mise.toml').read_text()
        # Other tasks use TOML 1.1 inline tables; inspect these TOML 1.0 sections
        # without requiring a second parser dependency for the documentation tests.
        tasks = {}
        for name in ['release:copr', 'test:packages:copr']:
            section = re.search(r'(?ms)^\[tasks\."' + re.escape(name) + r'"\]\n(.*?)(?=^\[|\Z)', raw)
            self.assertIsNotNone(section)
            tasks[name] = tomllib.loads(section[1])
        self.assertEqual({'go': '{{ vars.tool_version_go }}'}, tasks['release:copr']['tools'])
        self.assertTrue(tasks['release:copr']['raw'])
        self.assertTrue(tasks['release:copr']['raw_args'])
        self.assertEqual('go run ./cmd/build copr submit', tasks['release:copr']['run'])
        self.assertIn("test_copr_*.py", tasks['test:packages:copr']['run'][0])
        self.assertIn('./internal/build/copr', tasks['test:packages:copr']['run'][1])
        self.assertIn('./internal/build/single', tasks['test:packages:copr']['run'][1])
        self.assertIn('./cmd/package-linux', tasks['test:packages:copr']['run'][1])
        steps = self.build['jobs']['test-linux-packages']['steps']
        self.assertTrue(any(step.get('run') == 'mise run test:packages:copr' for step in steps))
        self.assertIn('test-linux-packages', self.build['jobs']['package']['needs'])

    def test_guide_distinguishes_admin_setup_submission_and_offline_product_build(self):
        for text in ['add-package-custom', 'edit-package-custom', '--script-builddeps',
                     'Settings → Integrations', 'COPR_ENABLED', 'COPR_WEBHOOK_URL',
                     'hook_payload', 'COPR_RESULTDIR', 'sourceSHA256', '--dry-run',
                     'does not wait', 'No automatic POST retries', 'already published',
                     'Do not submit its raw URL', 'does not fetch it',
                     'Enable internet access during builds', 'alpha and beta',
                     'Do not rerun the entire GitHub release']:
            self.assertIn(text, self.guide)
        self.assertIn('/webhooks/custom/275032/<UUID>/bifroest/', self.guide)
        self.assertIn('No COPR API login/token is needed', self.guide)
        self.assertNotIn('Set `upstream_version`', self.guide)
        self.assertNotRegex(self.guide, r'copr-cli (?:delete|delete-build|delete-package)\b')
        self.assertIn('go run ./cmd/build copr submit', self.guide)
        self.assertIn('--script contrib/packages/linux/copr-source.py', self.guide)
        self.assertIn("--script-builddeps 'python3 curl tar zstd'", self.guide)
        for token in ['4096 characters', 'without a wrapper', 'no script update',
                      'archive-only', 'Go submitter verifies', 'version --long=true', '-trimpath']:
            self.assertIn(token, self.guide)
        self.assertNotIn('--script contrib/packages/linux/copr-bootstrap.py', self.guide)
        self.assertIn('Python only prepares sources inside COPR', self.guide)
        self.assertNotIn('copr-release.py', self.guide)

    def test_go_command_is_registered_without_requiring_github_credentials(self):
        source = (ROOT / 'cmd/build/cli.go').read_text()
        self.assertIn('mode == "copr"', source)
        self.assertIn('app.WithCommand(coprCommand())', source)
        self.assertIn('cli.NewSimpleCommand("copr"', source)
        command = (ROOT / 'cmd/build/copr.go').read_text()
        self.assertIn('client.Submit(', command)
        self.assertNotIn('python', command)
        self.assertNotIn('exec.Command', command)

    def test_template_has_exactly_one_placeholder_and_no_stale_release_version(self):
        spec = (ROOT / 'contrib/packages/linux/bifroest.spec').read_text()
        self.assertEqual(1, spec.count('@UPSTREAM_VERSION@'))
        self.assertNotRegex(spec, re.compile(r'^%global upstream_version [0-9]', re.M))
        self.assertIn('%global upstream_tag v%{upstream_version}', spec)
