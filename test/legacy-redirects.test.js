const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { runInNewContext } = require('node:vm');
const { join } = require('node:path');

const script = readFileSync(join(__dirname, '../docs/assets/legacy-redirects.js'), 'utf8');
const todo = 'TODO! Remove this legacy redirects by 2030-01-01.';

function redirect(
    path,
    page = 'distribution',
    navigation = 'material',
    markerPresent = true,
) {
    const source = readFileSync(join(__dirname, `../docs/setup/${page}.md`), 'utf8');
    const [, kind, target] = source.match(
        /data-legacy-redirect="([^"]+)" data-legacy-target="([^"]+)"/,
    );
    const marker = markerPresent
        ? { dataset: { legacyRedirect: kind, legacyTarget: target } }
        : null;
    const replacements = [];
    const location = new URL(path, 'https://docs.example.org');
    location.replace = (url) => replacements.push(url);
    let loaded;
    const context = {
        URL,
        location,
        document: {
            readyState: navigation === 'loading' ? 'loading' : 'complete',
            querySelector(selector) {
                assert.equal(selector, '[data-legacy-redirect]');
                return marker;
            },
            addEventListener(event, callback) {
                assert.equal(event, 'DOMContentLoaded');
                loaded = callback;
            },
        },
    };
    if (navigation === 'material') {
        context.document$ = {
            subscribe: (callback) => {
                loaded = callback;
            },
        };
    }
    runInNewContext(script, context);
    if (loaded) {
        loaded();
    }
    return replacements.map((url) => url.replace('https://docs.example.org', ''));
}

test('legacy pages are hidden from search, have a no-JavaScript fallback and carry the removal TODO', () => {
    assert.ok(script.includes(todo));
    for (const page of ['distribution', 'on-host', 'in-docker', 'in-kubernetes']) {
        const source = readFileSync(join(__dirname, `../docs/setup/${page}.md`), 'utf8');
        assert.ok(source.includes(todo), page);
        assert.match(source, /search:\n {2}exclude: true/);
        assert.match(source, /content: noindex, follow/);
        const target = source.match(/data-legacy-target="([^"]+)"/)[1];
        assert.ok(
            source.includes(
                `<noscript><meta http-equiv="refresh" content="0; url=${target}"></noscript>`,
            ),
            page,
        );
    }
});

test('every former distribution section routes to its combined installation page', () => {
    const routes = {
        '': '',
        'downloads-and-distributions': '',
        packaging: '#downloads',
        archive: '#downloads',
        'archive-matrix': '#downloads',
        'archive-syntax': '#downloads',
        'archive-examples': '#downloads',
        compatibility: '#downloads',
        os: '#downloads',
        linux: 'linux/',
        'linux-generic': 'linux/#generic',
        'linux-extended': 'linux/#extended',
        darwin: 'macos/',
        'darwin-generic': 'macos/#generic',
        'darwin-extended': 'macos/#extended',
        macos: 'macos/',
        'macos-generic': 'macos/#generic',
        'macos-extended': 'macos/#extended',
        windows: 'windows/',
        'windows-generic': 'windows/#generic',
        'windows-extended': 'windows/#extended',
        image: 'docker/',
        'image-matrix': 'docker/#supported-platforms',
        'image-syntax': 'docker/#pull-this-release',
        'image-examples': 'docker/#pull-this-release',
        helm: 'kubernetes/',
        compliance: '#checksums-licenses-and-sboms',
        'archive-compliance': '#checksums-licenses-and-sboms',
        'image-compliance': 'docker/#image-sboms',
    };
    for (const prefix of ['', '/v1.2.3-beta1', '/preview/v1.2.3']) {
        for (const [hash, target] of Object.entries(routes)) {
            assert.deepEqual(redirect(`${prefix}/setup/distribution/${hash ? `#${hash}` : ''}`), [
                `${prefix}/setup/${target}`,
            ]);
        }
    }
});

test('host and container guide redirects retain useful sections', () => {
    for (const [page, hash, target] of [
        ['on-host', '', '#installation'],
        ['on-host', '#installing-on-host', '#installation'],
        ['on-host', '#linux', 'linux/#installation'],
        ['on-host', '#windows', 'windows/#manual-zip-installation'],
        ['on-host', '#macos', 'macos/#installation'],
        ['on-host', '#next-steps', '#whats-next'],
        ['in-docker', '#linux', 'docker/#linux'],
        ['in-kubernetes', '#http-ingress', 'kubernetes/#http-ingress'],
    ]) {
        assert.deepEqual(redirect(`/v1.2.3/setup/${page}/${hash}`, page), [
            `/v1.2.3/setup/${target}`,
        ]);
    }
});

test('redirects handle index.html, missing slash, encoded fragments and query strings', () => {
    for (const path of ['distribution', 'distribution/', 'distribution/index.html']) {
        assert.deepEqual(redirect(`/v1.2.3/setup/${path}?from=legacy#linux%2Dgeneric`), [
            '/v1.2.3/setup/linux/?from=legacy#generic',
        ]);
    }
    for (const hash of ['unknown', '%invalid', 'https://evil.example/']) {
        assert.deepEqual(redirect(`/setup/distribution/#${hash}`), [`/setup/#${hash}`]);
    }
});

test('works with Material instant navigation, normal loading and no marker on current pages', () => {
    for (const navigation of ['material', 'loading', 'complete']) {
        assert.deepEqual(redirect('/setup/distribution/#linux', 'distribution', navigation), [
            '/setup/linux/',
        ]);
        assert.deepEqual(redirect('/setup/', 'distribution', navigation, false), []);
    }
});
