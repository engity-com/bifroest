// TODO! Remove this legacy redirects by 2030-01-01.
// Fragments never reach the web server, so old section links need client-side
// routing. Relative targets preserve the current documentation version prefix.
const legacyDistributionRoutes = new Map([
    ['', './'],
    ['downloads-and-distributions', './'],
    ['packaging', '#downloads'],
    ['archive', '#downloads'],
    ['archive-matrix', '#downloads'],
    ['archive-syntax', '#downloads'],
    ['archive-examples', '#downloads'],
    ['compatibility', '#downloads'],
    ['os', '#downloads'],
    ['linux', 'linux/'],
    ['linux-generic', 'linux/#generic'],
    ['linux-extended', 'linux/#extended'],
    ['darwin', 'macos/'],
    ['darwin-generic', 'macos/#generic'],
    ['darwin-extended', 'macos/#extended'],
    ['macos', 'macos/'],
    ['macos-generic', 'macos/#generic'],
    ['macos-extended', 'macos/#extended'],
    ['windows', 'windows/'],
    ['windows-generic', 'windows/#generic'],
    ['windows-extended', 'windows/#extended'],
    ['image', 'docker/'],
    ['image-matrix', 'docker/#supported-platforms'],
    ['image-syntax', 'docker/#pull-this-release'],
    ['image-examples', 'docker/#pull-this-release'],
    ['helm', 'kubernetes/'],
    ['compliance', '#checksums-licenses-and-sboms'],
    ['archive-compliance', '#checksums-licenses-and-sboms'],
    ['image-compliance', 'docker/#image-sboms'],
]);

const legacyHostRoutes = new Map([
    ['', '#installation'],
    ['installing-on-host', '#installation'],
    ['linux', 'linux/#installation'],
    ['windows', 'windows/#manual-zip-installation'],
    ['macos', 'macos/#installation'],
    ['next-steps', '#whats-next'],
]);

function redirectLegacyInstallationPage() {
    const marker = document.querySelector('[data-legacy-redirect]');
    if (!marker) {
        return;
    }

    const source = new URL(location.href);
    source.pathname = source.pathname.replace(/\/index\.html$/, '/').replace(/\/?$/, '/');
    let destination = new URL(marker.dataset.legacyTarget, source);
    const routes =
        marker.dataset.legacyRedirect === 'distribution'
            ? legacyDistributionRoutes
            : marker.dataset.legacyRedirect === 'on-host'
              ? legacyHostRoutes
              : undefined;
    let fragment = location.hash.slice(1);
    try {
        fragment = decodeURIComponent(fragment);
    } catch (_) {
        // A malformed fragment must not prevent the page-level redirect.
    }
    const route = routes?.get(fragment.toLowerCase());
    if (route !== undefined) {
        destination = new URL(route, destination);
    } else {
        destination.hash = location.hash;
    }
    destination.search = location.search;
    if (destination.href !== location.href) {
        location.replace(destination.href);
    }
}

if (typeof document$ !== 'undefined' && typeof document$.subscribe === 'function') {
    document$.subscribe(redirectLegacyInstallationPage);
} else if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', redirectLegacyInstallationPage);
} else {
    redirectLegacyInstallationPage();
}
