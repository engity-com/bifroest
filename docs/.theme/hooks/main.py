import os
import posixpath

from jinja2.filters import do_striptags
from markdown.extensions.toc import slugify
from mkdocs.structure.pages import Page


def tab_slugify(value, separator):
    slug = slugify(value, separator)
    if slug in {'deb', 'rpm', 'arch', 'apk', 'pkg', 'msi', 'tgz', 'zip'}:
        return f'package{separator}{slug}'
    return slug


def on_config(config):
    if 'pymdownx.tabbed' in config.markdown_extensions:
        config.mdx_configs.setdefault('pymdownx.tabbed', {})['slugify'] = tab_slugify
    return config


# noinspection PyUnusedLocal
def on_page_context(context, page: Page, config, nav):
    # Match the theme's final document title, after Markdown rendering.
    is_homepage = page.is_homepage or page.file.dest_path == "index.html"
    if page.meta.get("title"):
        title = f"{page.meta['title']} - {config.site_name}"
    elif page.title and not page.is_homepage:
        title = f"{do_striptags(page.title)} - {config.site_name}"
    else:
        title = config.site_name

    description = page.meta.get("description") or config.site_description
    url = ("{}".
           format(posixpath.join(config.site_url or ".", config.extra["social_banner"])).
           replace(os.path.sep, "/")
           )

    metadata = [
        {"property": "og:locale", "content": "en_US"},
        {"property": "og:type", "content": "website" if is_homepage else "article"},
        {"property": "og:title", "content": title},
        {"property": "og:image", "content": url},
        {"property": "og:image:type", "content": "image/png"},
        {"property": "og:image:width", "content": "1280"},
        {"property": "og:image:height", "content": "640"},
        {"property": "og:url", "content": page.canonical_url},

        {"name": "twitter:site", "content": "@ENGITY_com"},
        {"name": "twitter:card", "content": "summary_large_image"},
        {"name": "twitter:title", "content": title},
        {"name": "twitter:image", "content": url}
    ]
    if description:
        metadata += [
            {"property": "og:description", "content": description},
            {"name": "twitter:description", "content": description},
        ]
    page.meta["meta"] = page.meta.get("meta", []) + metadata
    return context
