// Preserve the existing image-reference link's copy-or-open behavior.
document.addEventListener('click', (event) => {
    const link = event.target.closest?.('[data-bifroest-image-reference]');
    if (!link || !navigator.clipboard || !window.isSecureContext) {
        return;
    }
    event.preventDefault();
    const fallback = () => window.location.assign(link.href);
    try {
        navigator.clipboard.writeText(link.dataset.reference).catch(fallback);
    } catch (_) {
        fallback();
    }
});
