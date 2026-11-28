import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { readToolVersions, requirePinnedBun, toolVersion } from '../scripts/tool-versions.ts';

test('tool guards follow catalog changes and still reject an unpinned runtime', (t) => {
    const root = mkdtempSync(join(tmpdir(), 'bifroest-tool-catalog-'));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const catalog = join(root, 'mise.tools.yaml');
    writeFileSync(
        catalog,
        `# Preserve MISE's flat quoted catalog.\r\ntool_version_bun: "${process.versions.bun}" # Bun\r\ntool_version_go: "1.27.4"\r\n`,
    );
    assert.equal(toolVersion('bun', root), process.versions.bun);
    assert.equal(toolVersion('go', root), '1.27.4');
    assert.doesNotThrow(() => requirePinnedBun(root));
    writeFileSync(catalog, 'tool_version_bun: "99.0.0"\n');
    assert.equal(toolVersion('bun', root), '99.0.0');
    assert.throws(() => requirePinnedBun(root), /MISE-pinned Bun 99\.0\.0/u);
    assert.throws(() => toolVersion('missing', root), /Missing tool version/u);
});

test('catalog parsing fails closed for empty, ambiguous or executable values', (t) => {
    const root = mkdtempSync(join(tmpdir(), 'bifroest-invalid-tool-catalog-'));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    for (const raw of [
        '',
        'tool_version_bun: 1',
        'tool_version_bun: "latest"',
        'tool_version_bun: "{{ exec(command=\'bad\') }}"',
        'tool_version_bun: "1.4.5"\ntool_version_bun: "1.4.4"',
        'tool_version_bun: &version "1.4.5"',
    ]) {
        writeFileSync(join(root, 'mise.tools.yaml'), raw);
        assert.throws(() => readToolVersions(root));
    }
});
