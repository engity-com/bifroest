// Extend OINK's version trigger and choices without replacing its disclosure.
// Hosting owns release state: old artifacts must notice new releases.
(() => {
    const {
        bifroestBuiltPrefix: builtPrefix,
        bifroestVersionPreview: previewOrigin,
        bifroestPreviewRelease: previewRelease,
    } = document.currentScript.dataset;
    // The shared index stores build-time paths. Resolve them in the mount
    // that supplied the index, preserving native search ranking and anchors.
    const indexSrc = document.getElementById('td-shell-search')?.dataset.tdIndexSrc;
    const search = window.OinkSearchEngine;
    if (builtPrefix && indexSrc && search) {
        const mount = new URL('.', new URL(indexSrc, document.baseURI)).pathname;
        if (mount !== builtPrefix) {
            const create = search.create;
            search.create = (documents, ...options) =>
                create(
                    documents.map((doc) =>
                        doc.ref?.startsWith(builtPrefix)
                            ? { ...doc, ref: mount + doc.ref.slice(builtPrefix.length) }
                            : doc,
                    ),
                    ...options,
                );
        }
    }
    const path = location.pathname;
    const version = /^\/(v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\//.exec(path)?.[1];
    const pr = /^\/pr-(\d+)\//.exec(path)?.[1];
    const validPath = (value) =>
        typeof value === 'string' && /^\/(?:v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\/)?$/.test(value);
    const setVersionLabel = (label, text) => {
        if (!label || !text) {
            return;
        }
        const trigger = label.parentElement;
        label.textContent = text;
        trigger.setAttribute('aria-label', `${label.dataset.menuName}: ${text}`);
        trigger.title = `${label.dataset.menuName}: ${text}`;
    };
    const menus = Array.from(
        document.querySelectorAll('.td-nav-version-menu, [data-td-version-menu]'),
        (menu) => {
            const list = menu.querySelector('.td-nav-hover-menu__pop, .td-version-menu__list');
            const current = list.querySelector('[aria-current="page"]');
            const trigger = menu.querySelector('[data-td-nav-hover-trigger]');
            let label;
            if (trigger && current && menu.matches('.td-nav-version-menu')) {
                label = document.createElement('span');
                label.className = 'bifroest-version-label';
                label.dataset.menuName = trigger.getAttribute('aria-label');
                label.setAttribute('aria-hidden', 'true');
                trigger.append(label);
                setVersionLabel(
                    label,
                    previewRelease ? `Preview · ${previewRelease}` : current.textContent.trim(),
                );
            }
            return {
                menu,
                list,
                // Clone native entries rather than introduce another menu component.
                template: list.querySelector('a[href]'),
                current,
                label,
                activeClass: list.matches('ul') ? 'active' : 'td-is-active',
            };
        },
    );
    let menuRequest;
    async function loadMenu() {
        if (!menuRequest) {
            menuRequest = fetch('/versions-v2.json')
                .then((response) => {
                    if (!response.ok) {
                        throw new Error('Versions index unavailable');
                    }
                    return response.json();
                })
                .then((entries) => {
                    if (!Array.isArray(entries)) {
                        throw new Error('Invalid versions index');
                    }
                    entries = entries.filter(
                        (entry) =>
                            typeof entry?.tag === 'string' &&
                            typeof entry.title === 'string' &&
                            entry.title.trim() !== '' &&
                            validPath(entry.path),
                    );
                    if (entries.length === 0) {
                        throw new Error('Empty versions index');
                    }
                    for (const { menu, list, template, current, label, activeClass } of menus) {
                        const focusedPath = list.contains(document.activeElement)
                            ? new URL(document.activeElement.href).pathname
                            : undefined;
                        const currentPath = current ? new URL(current.href).pathname : undefined;
                        const isCurrent = (entry) =>
                            !previewOrigin &&
                            !pr &&
                            [
                                entry.path,
                                ...(Array.isArray(entry.aliases) ? entry.aliases : []),
                            ].some(
                                (alias) =>
                                    alias === currentPath ||
                                    alias === (version ? `/${version}/` : '/'),
                            );
                        const selected = entries.find(isCurrent);
                        setVersionLabel(label, selected?.tag);
                        const choices = entries.map((entry) => {
                            const link = template.cloneNode(true);
                            link.textContent =
                                entry.latest === true ? `Latest (${entry.title})` : entry.title;
                            // The preview has no local copies of published versions.
                            link.href = previewOrigin
                                ? new URL(entry.path, previewOrigin).href
                                : entry.path;
                            link.classList.toggle(activeClass, isCurrent(entry));
                            link.removeAttribute('aria-current');
                            if (isCurrent(entry)) {
                                link.setAttribute('aria-current', 'page');
                            }
                            return link;
                        });
                        // The filtered index may omit an archived release or a PR.
                        // Keep the native build-time current entry in that case.
                        if (current && !selected) {
                            choices.unshift(current.cloneNode(true));
                        }
                        list.replaceChildren(
                            ...choices.map((link) => {
                                if (!list.matches('ul')) {
                                    return link;
                                }
                                const item = document.createElement('li');
                                item.append(link);
                                return item;
                            }),
                        );
                        if (focusedPath) {
                            const focused =
                                choices.find(
                                    (link) => new URL(link.href).pathname === focusedPath,
                                ) ||
                                choices.find((link) => link.hasAttribute('aria-current')) ||
                                menu.querySelector('[data-td-nav-hover-trigger]');
                            focused?.focus({ preventScroll: true });
                        }
                    }
                })
                .catch(() => {
                    // Keep the native offline links, and retry on the next opening.
                    menuRequest = undefined;
                });
        }
        await menuRequest;
    }
    for (const { menu } of menus) {
        menu.addEventListener('pointerenter', loadMenu);
        menu.addEventListener('focusin', loadMenu);
        menu.addEventListener('click', loadMenu);
    }

    const banner = document.querySelector('[data-bifroest-release-banner="release"]');
    if (!banner || pr) {
        return;
    }
    fetch(version ? `/${version}/release.json` : '/release.json')
        .then((response) => (response.ok ? response.json() : null))
        .then((release) => {
            if (
                location.pathname !== path ||
                typeof release?.latest?.title !== 'string' ||
                !validPath(release.latest.path) ||
                release.isLatest !== false
            ) {
                return;
            }
            banner.querySelector('[data-bifroest-release-message]').textContent =
                release.prerelease === true
                    ? "You're viewing a pre-release version."
                    : "You're not viewing the latest version.";
            const latest = banner.querySelector('[data-bifroest-release-latest]');
            latest.href = release.latest.path;
            latest.textContent = `Go to latest stable (${release.latest.title}).`;
            banner.hidden = false;
        })
        .catch(() => {
            // Missing metadata must not claim that a release is outdated.
        });
})();
