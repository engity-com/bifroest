// Keep the existing SVG lettering in sync with OINK's selected color mode,
// including a manual choice that differs from the operating system.
(() => {
    const revision = document.currentScript.dataset.bifroestBrandVersion;
    const wordmarks = Array.from(
        document.querySelectorAll('.td-nav-wordmark, .td-shell-brand-logo--wordmark'),
    );
    if (wordmarks.length === 0) {
        return;
    }
    const root = document.documentElement;
    const update = () => {
        const view = root.dataset.bsTheme === 'dark' ? 'wordmark-dark' : 'wordmark-light';
        for (const image of wordmarks) {
            const source = new URL(image.src);
            if (/^#wordmark(?:-light|-dark)?$/.test(source.hash)) {
                source.hash = view;
                // A previously cached full logo may predate the named views.
                source.searchParams.set('brand', revision);
                if (image.src !== source.href) {
                    image.src = source.href;
                }
            }
        }
    };
    update();
    new MutationObserver(update).observe(root, {
        attributes: true,
        attributeFilter: ['data-bs-theme'],
    });
})();
