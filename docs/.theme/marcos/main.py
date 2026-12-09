import html
import json
import os as pos
import os.path as path
import re
from collections import OrderedDict
from enum import Enum
from pathlib import Path, PurePath
from typing import Sequence, List
from urllib.parse import parse_qs, quote, urlparse
from xml.etree import ElementTree

from mkdocs.structure.files import File
from mkdocs_macros.context import Files
from mkdocs_macros.plugin import MacrosPlugin

repo = "engity-com/bifroest"
repo_http_url = "https://github.com/" + repo
repo_raw_url = "https://raw.githubusercontent.com/" + repo
repo_container_uri = "ghcr.io/" + repo
download_icons = Path(__file__).resolve().parents[2] / 'assets' / 'downloads'
svg_namespace = 'http://www.w3.org/2000/svg'
ElementTree.register_namespace('', svg_namespace)
raw_version = pos.getenv('VERSION')
release = (("v" if raw_version.__len__() > 0 and raw_version[
    0].isdigit() else "") + raw_version) if raw_version is not None and raw_version.__len__() > 0 else "latest"
branch = (("v" if raw_version.__len__() > 0 and raw_version[
    0].isdigit() else "") + raw_version) if raw_version is not None and raw_version.__len__() > 0 else "main"


class Packaging(str, Enum):
    archive = 'archive'
    image = 'image'


class Os(str, Enum):
    linux = 'linux'
    darwin = 'darwin'
    windows = 'windows'

    @property
    def display_name(self) -> str:
        return {Os.linux: 'Linux', Os.darwin: 'macOS', Os.windows: 'Windows'}[self]


class Arch(str, Enum):
    i386 = '386'
    amd64 = 'amd64'
    armv6 = 'armv6'
    armv7 = 'armv7'
    arm64 = 'arm64'
    riscv64 = 'riscv64'


class EditionKind(str, Enum):
    generic = 'generic'
    extended = 'extended'


class Edition:
    os: Os
    arch: Arch
    kind: EditionKind
    binary_supported: bool
    image_supported: bool

    def __init__(
            self,
            o: Os,
            arch: Arch,
            kind: EditionKind,
            binary_supported: bool = False,
            image_supported: bool = False
    ):
        self.os = o
        self.arch = arch
        self.kind = kind
        self.binary_supported = binary_supported
        self.image_supported = image_supported

        if not binary_supported and image_supported:
            raise Exception(f"image can't be supported if binary isn't")


def editions_of(
        o: Os,
        arch: Arch,
        generic_binary_supported: bool = False,
        generic_image_supported: bool = False,
        extended_binary_supported: bool = False,
        extended_image_supported: bool = False,
) -> List[Edition]:
    if not generic_binary_supported and extended_binary_supported:
        raise Exception(f"extended can't be supported if generic isn't")

    if not generic_binary_supported:
        return []

    generic = Edition(o, arch, EditionKind.generic, generic_binary_supported, generic_image_supported)

    if not extended_binary_supported:
        return [generic]

    return [
        generic,
        Edition(o, arch, EditionKind.extended, extended_binary_supported, extended_image_supported),
    ]


class SupportMatrix:
    entries: OrderedDict[Os, OrderedDict[Arch, OrderedDict[EditionKind, Edition]]]

    def __init__(self, *edss: List[Edition]):
        self.entries: OrderedDict[Os, OrderedDict[Arch, OrderedDict[EditionKind, Edition]]] = OrderedDict({})

        for eds in edss:
            for ed in eds:
                if not self.entries.__contains__(ed.os):
                    self.entries[ed.os] = OrderedDict[Arch, OrderedDict[EditionKind, Edition]]({})
                by_os = self.entries[ed.os]

                if not by_os.__contains__(ed.arch):
                    by_os[ed.arch] = OrderedDict[EditionKind, Edition]({})
                by_arch = by_os[ed.arch]

                by_arch[ed.kind] = ed

    def lookup(
            self,
            os: Os | str,
            arch: Arch | str,
            kind: EditionKind | str
    ) -> Edition | None:

        if type(os) is str:
            os = Os[os]

        if type(arch) is str:
            arch = Arch[arch]

        if type(kind) is str:
            kind = EditionKind[kind]

        if not self.entries.__contains__(os):
            return None

        if not self.entries[os].__contains__(arch):
            return None

        if not self.entries[os][arch].__contains__(kind):
            return None

        return self.entries[os][arch][kind]

    def is_binary_supported(
            self,
            os: Os | str,
            arch: Arch | str,
            kind: EditionKind | str
    ) -> bool:

        ed = self.lookup(os, arch, kind)

        return False if ed.binary_supported is None else ed.binary_supported

    def is_image_supported(
            self,
            os: Os | str,
            arch: Arch | str,
            kind: EditionKind | str
    ) -> bool:

        ed = self.lookup(os, arch, kind)

        return False if ed.image_supported is None else ed.image_supported


support_matrix = SupportMatrix(
    editions_of(
        Os.linux, Arch.i386,
        True, True,
        True, False
    ),
    editions_of(
        Os.linux, Arch.amd64,
        True, True,
        True, True
    ),
    editions_of(
        Os.linux, Arch.armv6,
        True, True,
        False, False
    ),
    editions_of(
        Os.linux, Arch.armv7,
        True, True,
        True, True
    ),
    editions_of(
        Os.linux, Arch.arm64,
        True, True,
        True, True
    ),
    editions_of(
        Os.linux, Arch.riscv64,
        True, True,
        False, False
    ),

    editions_of(
        Os.darwin, Arch.amd64,
        True, False,
    ),
    editions_of(
        Os.darwin, Arch.arm64,
        True, False,
    ),

    editions_of(
        Os.windows, Arch.amd64,
        True, True,
    ),
    editions_of(
        Os.windows, Arch.arm64,
        True, False,
    )
)


def load_release_manifest() -> dict:
    filename = pos.getenv('RELEASE_MANIFEST_FILE')
    if filename is None or filename.__len__() == 0:
        return fallback_release_manifest()

    with open(filename, 'r', encoding='utf-8') as source:
        manifest = json.load(source)
    if manifest.get('schemaVersion') not in (1, 2):
        raise Exception(f"unsupported release manifest schema in {filename}")
    if manifest.get('project') != repo:
        raise Exception(f"release manifest project does not match {repo}")
    if release != 'latest' and manifest.get('version') != release:
        raise Exception(f"release manifest version {manifest.get('version')} does not match {release}")

    assets = manifest.get('assets')
    variants = manifest.get('variants')
    if not isinstance(assets, list) or not isinstance(variants, list):
        raise Exception("release manifest has no asset or variant inventory")
    for key in ('manifestAsset', 'checksumAsset'):
        name = manifest.get(key)
        if not isinstance(name, str) or path.basename(name) != name:
            raise Exception(f"release manifest has invalid {key}")
    asset_names = set()
    for asset in assets:
        name = asset.get('name')
        if not isinstance(name, str) or path.basename(name) != name or name in asset_names:
            raise Exception(f"invalid or duplicate release asset name {name}")
        asset_names.add(name)

    referenced = set()
    for variant in variants:
        for key in ('archive', 'installer', 'deb', 'rpm', 'archlinux', 'apk', 'notice'):
            if variant.get(key):
                referenced.add(variant[key])
        for subject in variant.get('sboms', {}).values():
            for name in subject.values():
                if name:
                    referenced.add(name)
    if manifest.get('chart'):
        chart = manifest['chart']
        referenced.add(chart['asset'])
        if chart.get('version') != manifest.get('version', '').removeprefix('v'):
            raise Exception("release chart version does not match the application")
    if 'sourceBundle' in manifest:
        source_bundle = manifest['sourceBundle']
        if not isinstance(source_bundle, str) or re.fullmatch(r'bifroest-(?:[A-Za-z0-9._-]+-)?source-bundle\.tzst', source_bundle) is None:
            raise Exception("release manifest has an invalid source bundle")
        referenced.add(source_bundle)
    if 'sourceWithWebUIBundle' in manifest:
        source_bundle = manifest['sourceWithWebUIBundle']
        # Older published manifests keep their original versioned asset names.
        if source_bundle not in ('bifroest-source-with-webui-bundle.tzst',
                                 f'bifroest-{manifest["version"]}-source-with-webui-bundle.tzst'):
            raise Exception("release manifest has an invalid source-with-webui bundle")
        referenced.add(source_bundle)
    missing_inventory = referenced - asset_names
    if missing_inventory:
        raise Exception(f"release manifest references unknown assets: {sorted(missing_inventory)}")

    expected_variants = set()
    expected_images = set()
    for o, by_os in support_matrix.entries.items():
        for arch, by_arch in by_os.items():
            for kind, edition in by_arch.items():
                if edition.binary_supported:
                    key = (o.value, arch.value, kind.value)
                    expected_variants.add(key)
                    if edition.image_supported:
                        expected_images.add(key)
    actual_variants = set()
    actual_images = set()
    for variant in variants:
        key = (variant.get('os'), variant.get('architecture'), variant.get('edition'))
        if key in actual_variants:
            raise Exception(f"duplicate release variant {key}")
        actual_variants.add(key)
        if not variant.get('archive'):
            raise Exception(f"release variant {key} has no archive")
        if manifest['schemaVersion'] == 1 and not variant.get('notice'):
            raise Exception(f"release variant {key} has no notice")
        archive_sboms = variant.get('sboms', {}).get('archive', {})
        if not archive_sboms.get('spdx') or not archive_sboms.get('cycloneDx'):
            raise Exception(f"release variant {key} has incomplete archive SBOMs")
        installer = variant.get('installer')
        installer_sboms = variant.get('sboms', {}).get('installer')
        if installer:
            if key[0] not in ('windows', 'darwin') or key[1] not in ('amd64', 'arm64') or key[2] != 'generic':
                raise Exception(f"release variant {key} has an invalid installer platform")
            if not installer.endswith('.msi' if key[0] == 'windows' else '.pkg'):
                raise Exception(f"release variant {key} has an invalid installer format")
            if not installer_sboms or not installer_sboms.get('spdx') or not installer_sboms.get('cycloneDx'):
                raise Exception(f"release variant {key} has incomplete installer SBOMs")
        elif installer_sboms is not None:
            raise Exception(f"release variant {key} has installer SBOMs without an installer")
        for format, extension in [('deb', '.deb'), ('rpm', '.rpm'),
                                  ('archlinux', '.pkg.tar.zst'), ('apk', '.apk')]:
            package = variant.get(format)
            sboms = variant.get('sboms', {}).get(format)
            if package:
                if key[0] != 'linux' or key not in expected_variants or (format == 'apk' and key[2] != 'generic') or not isinstance(package, str) or not package.endswith(extension):
                    raise Exception(f"release variant {key} has an invalid {format.upper()} package")
                if not sboms or not sboms.get('spdx') or not sboms.get('cycloneDx'):
                    raise Exception(f"release variant {key} has incomplete {format.upper()} SBOMs")
            elif sboms is not None:
                raise Exception(f"release variant {key} has {format.upper()} SBOMs without a package")
        if variant.get('image') is not None:
            actual_images.add(key)
            image_sboms = variant.get('sboms', {}).get('image', {})
            if not image_sboms.get('spdx') or not image_sboms.get('cycloneDx'):
                raise Exception(f"release variant {key} has incomplete image SBOMs")
    if actual_variants != expected_variants:
        raise Exception("release variants do not match the documented support matrix")
    if actual_images != expected_images:
        raise Exception("release image variants do not match the documented support matrix")

    inventory_filename = pos.getenv('RELEASE_ASSETS_FILE')
    if inventory_filename is not None and inventory_filename.__len__() > 0:
        with open(inventory_filename, 'r', encoding='utf-8') as source:
            published = {line.strip() for line in source if line.strip().__len__() > 0}
        expected = asset_names | {manifest['manifestAsset'], manifest['checksumAsset']}
        missing_release_assets = expected - published
        if missing_release_assets:
            raise Exception(f"release is missing assets: {sorted(missing_release_assets)}")
        unexpected_release_assets = published - expected
        if unexpected_release_assets:
            raise Exception(f"release has unexpected assets: {sorted(unexpected_release_assets)}")

    return manifest


def fallback_release_manifest() -> dict:
    # Local previews without a release manifest show this checkout's package
    # formats. Explicit release manifests remain authoritative and are never
    # supplemented with packages missing from that release.
    variants = []
    version = raw_version[1:] if raw_version is not None and raw_version.startswith('v') else raw_version
    for o, by_os in support_matrix.entries.items():
        for arch, by_arch in by_os.items():
            for kind, edition in by_arch.items():
                if not edition.binary_supported:
                    continue
                prefix = f"bifroest-{o.value}-{arch.value}-{kind.value}"
                archive = prefix + ('.zip' if o == Os.windows else '.tgz')
                variant = {
                    'os': o.value,
                    'architecture': arch.value,
                    'edition': kind.value,
                    'archive': archive,
                    'sboms': {
                        'archive': {
                            'spdx': archive + '.spdx.json',
                            'cycloneDx': archive + '.cdx.json',
                        }
                    },
                }
                if o in (Os.windows, Os.darwin) and arch in (Arch.amd64, Arch.arm64) and kind == EditionKind.generic:
                    installer = prefix + ('.msi' if o == Os.windows else '.pkg')
                    variant['installer'] = installer
                    variant['sboms']['installer'] = {
                        'spdx': installer + '.spdx.json',
                        'cycloneDx': installer + '.cdx.json',
                    }
                if o == Os.linux:
                    for format, extension in [('deb', '.deb'), ('rpm', '.rpm'),
                                              ('archlinux', '.pkg.tar.zst'), ('apk', '.apk')]:
                        if format == 'apk' and kind != EditionKind.generic:
                            continue
                        package = prefix + extension
                        variant[format] = package
                        variant['sboms'][format] = {
                            'spdx': package + '.spdx.json',
                            'cycloneDx': package + '.cdx.json',
                        }
                if edition.image_supported:
                    image_name = f"bifroest-image-{o.value}-{arch.value}-{kind.value}"
                    tag = kind.value if version is None or version.__len__() == 0 else f"{kind.value}-{version}"
                    variant['sboms']['image'] = {
                        'spdx': image_name + '.spdx.json',
                        'cycloneDx': image_name + '.cdx.json',
                    }
                    variant['image'] = {'tag': f"{repo_container_uri}:{tag}"}
                variants.append(variant)
    result = {
        'schemaVersion': 2,
        'project': repo,
        'version': release,
        'manifestAsset': 'bifroest-release-manifest.json',
        'checksumAsset': 'bifroest-checksums.txt',
        'assets': [],
        'variants': variants,
    }
    if release != 'latest':
        result['sourceBundle'] = 'bifroest-source-bundle.tzst'
        result['sourceWithWebUIBundle'] = 'bifroest-source-with-webui-bundle.tzst'
    return result


def resolve_container_image_reference(image: dict, registry: str) -> tuple[str, str | None]:
    raw_tag = image.get('tag')
    if raw_tag is not None and not isinstance(raw_tag, str):
        raise Exception("release manifest has an invalid image tag")

    target_tag = None
    tagged_reference = None
    embedded_digest = None
    if raw_tag:
        parsed = urlparse(raw_tag)
        if parsed.scheme in ('http', 'https'):
            tags = parse_qs(parsed.query).get('tag', [])
            if tags:
                target_tag = tags[0]
        else:
            tagged_reference, _, embedded_digest = raw_tag.partition('@')
            last_slash = tagged_reference.rfind('/')
            last_colon = tagged_reference.rfind(':')
            if last_colon > last_slash:
                target_tag = tagged_reference[last_colon + 1:]

    if target_tag is not None and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}', target_tag) is None:
        raise Exception(f"release manifest has an invalid image tag {target_tag}")

    digest = image.get('platformDigest') or image.get('indexDigest') or embedded_digest or None
    digest_reference = image.get('platformReference') if image.get('platformDigest') else image.get('indexReference')
    if digest is not None:
        if not isinstance(digest, str) or re.fullmatch(r'sha256:[0-9a-f]{64}', digest) is None:
            raise Exception(f"release manifest has an invalid image digest {digest}")

    repository = registry
    if digest_reference:
        if not isinstance(digest_reference, str):
            raise Exception("release manifest has an invalid image reference")
        repository = digest_reference.partition('@')[0]
    elif tagged_reference:
        last_slash = tagged_reference.rfind('/')
        last_colon = tagged_reference.rfind(':')
        repository = tagged_reference[:last_colon] if last_colon > last_slash else tagged_reference

    if not repository:
        raise Exception("release manifest has no image registry")
    reference = f"{repository}:{target_tag}" if target_tag else (tagged_reference or repository)
    if digest:
        reference = f"{reference.partition('@')[0]}@{digest}"
    return reference, target_tag


class TypeRefT:
    @property
    def title(self) -> str:
        pass

    @property
    def ref(self) -> str | None:
        pass

    @property
    def markdown(self) -> str:
        pass


class TypeRef:
    def __init__(
            self,
            title: str,
            ref: str | None,
            *args: TypeRefT | None,
    ):
        def filter_out_nones(candidate: TypeRefT | None) -> bool:
            return candidate is not None

        self.title = title
        self.ref = ref
        self.args = list(filter(filter_out_nones, args))

    @property
    def markdown(self) -> str:
        array = self.title == "Array" and self.ref is None and len(self.args) == 1
        if array:
            result = '<span data-hint-type="array">[]</span>'
        else:
            result = self.title
            if isinstance(self.ref, str):
                result = f"[{result}]({self.ref})"

        if len(self.args) > 0:
            if not array:
                result += "&lt;"
            first = True
            for arg in self.args:
                if first:
                    first = False
                else:
                    result += ","
                result += arg.markdown
            if not array:
                result += "&gt;"

        return result


def define_env(env: MacrosPlugin):
    @env.macro
    def property_extended(
            name: str,
            data_type: TypeRefT | TypeRef,
            default=None,
            required: bool = False,
            id_prefix: str | None = None,
            heading: int = 3,
            requirement: bool | str = False,
            optional: bool = False,
            template_context: TypeRefT | TypeRef | None = None,
    ):
        if id_prefix is None:
            id_prefix = ""
        id = f"{id_prefix}property-{name.replace("*", "any")}"

        result = "#" * heading
        result += f" `{name}`"
        result += f" {{ #{id} class=property-title }}\n"
        result += "/// html | div.property-description\n"
        result += "<span class=\"property-assign\"></span>"
        result += data_type.markdown

        if template_context is not None:
            templating: File = env.variables.files.get_file_from_path("reference/templating/index.md")
            templating_ref = PurePath(
                path.relpath(templating.src_path, path.dirname(env.page.file.src_path))).as_posix()
            result += f" [:material-file-replace-outline:{{ title=\"Templated with {template_context.title}\" data-hint-type=\"templated\" }}]({templating_ref}) {template_context.markdown}"

        if required:
            result += " :material-asterisk-circle-outline:{ title=\"Required\" data-hint-type=\"required\" }"
        if optional:
            result += " :material-radiobox-indeterminate-variant:{ title=\"Optional\" data-hint-type=\"optional\" }"
        if isinstance(requirement, str):
            result += f" [:material-lock-check-outline:{{ title=\"Requirement\" data-hint-type=\"requirement\" }}](#{requirement})"
        if isinstance(requirement, bool) and requirement:
            result += " :material-lock-check-outline:{ title=\"Requirement\" data-hint-type=\"requirement\" }"

        if default is not None:
            default_str = json.dumps(default, ensure_ascii=False)
            default_str = default_str.replace("`", "\\`")
            if len(default_str) > 30:
                result += f""" = :material-keyboard-return:\n///\n
```{{.json .property-description-default-block linenums=0}}
{default_str}
```
"""
            else:
                result += f" = <code>{html.escape(default_str)}</code>" + "\n///"
        else:
            result += "\n///"
        return result

    @env.macro
    def ref(
            title: str | None = None,
            ref: str | None = None,
            *args: TypeRef | TypeRefT | None,
    ) -> TypeRef | TypeRefT | None:
        if ref is not None:
            if title is None:
                if ref == "bool" or ref == "string" and ref == "number" and ref == "uint" and ref == "integer" and ref == "float":
                    title = ref
                else:
                    file: File = env.variables.files.get_file_from_path(
                        path.normpath(path.dirname(env.page.file.src_path) + "/" + ref))
                    if file is None:
                        title = path.basename(ref)
                    else:
                        title = file.page.title

            return TypeRef(title, ref, *args)

        if title is not None:
            return TypeRef(title, None, *args)

        return None

    @env.macro
    def array_ref(
            title: str | None = None,
            ref_n: str | None = None,
            *args: TypeRef | TypeRefT | None,
    ) -> TypeRef | TypeRefT | None:
        return ref("Array", None, ref(title, ref_n, *args))

    @env.macro
    def property(
            name: str,
            data_type: str | TypeRef | TypeRefT,
            data_type_reference: str | None = None,
            default=None,
            required: bool = False,
            id_prefix: str | None = "",
            heading: int = 3,
            requirement: bool = False,
            optional: bool = False,
            template_context_title: str | None = None,
            template_context: str | None = None,
    ):
        if isinstance(data_type, str):
            data_type = TypeRef(data_type, data_type_reference)

        return property_extended(
            name=name,
            data_type=data_type,
            default=default,
            required=required,
            id_prefix=id_prefix,
            heading=heading,
            requirement=requirement,
            optional=optional,
            template_context=ref(template_context_title, template_context)
        )

    @env.macro
    def flag_extended(
            name: str,
            data_type: TypeRefT | TypeRef | None,
            default=None,
            required: bool = False,
            id_prefix: str | None = None,
            heading: int = 3,
            aliases: Sequence[str] | None = None
    ):
        if id_prefix is None:
            id_prefix = ""
        id = f"{id_prefix}flag-{name.replace("*", "any")}"

        result = "#" * heading
        result += f" `--{name}`"
        result += f" {{ #{id} class=property-title }}\n"

        if data_type or (aliases is not None and len(aliases) > 0):
            result += "/// html | div.property-description\n"

            if aliases is not None and len(aliases) > 0:
                for alias in aliases:
                    if len(alias) == 1:
                        result += f"`-{alias}`{{. class=property-alias}}"
                    else:
                        result += f"`--{alias}`{{. class=property-alias}}"
            result += "<span class=\"property-assign\"></span>"
            result += data_type.markdown
            if required:
                result += " :material-asterisk-circle-outline:{ title=\"Required\" data-hint-type=\"required\" }"

            if default is not None:
                default_str = json.dumps(default, ensure_ascii=False)
                if len(default_str) > 30:
                    result += f""" = :material-keyboard-return:\n///\n
```{{.json .property-description-default-block linenums=0}}
{default_str}
```
"""
                else:
                    result += f" = `{default_str}`" + "\n///"
            else:
                result += "\n///"
        return result

    @env.macro
    def flag(
            name: str,
            data_type: str | TypeRef | TypeRefT | None = None,
            data_type_reference: str | None = None,
            default=None,
            required: bool = False,
            id_prefix: str | None = "",
            heading: int = 3,
            aliases: Sequence[str] | None = None
    ):
        if isinstance(data_type, str):
            data_type = TypeRef(data_type, data_type_reference)

        return flag_extended(
            name=name,
            data_type=data_type,
            default=default,
            required=required,
            id_prefix=id_prefix,
            heading=heading,
            aliases=aliases,
        )

    @env.macro
    def container_image_uri(
            tag: str | None = None
    ) -> str:
        if tag is not None and tag.find("*") >= 0:
            if raw_version is not None:
                tag = tag.replace("*", f"{"-" if tag.find("*") > 0 else ""}{raw_version.removeprefix('v')}")
            else:
                tag = tag.replace("*", "")

        return f"{repo_container_uri}{f":{tag}" if tag is not None else ""}"

    @env.macro
    def container_packages_url(tag: str | None = None) -> str:
        result = f"{repo_http_url}/pkgs/container/bifroest"
        return result if tag is None else f"{result}?tag={quote(tag, safe='')}"

    @env.macro
    def asset_url(file: str, raw: bool = False) -> str:
        if raw:
            return f"{repo_raw_url}/{branch}/{file}"

        return f"{repo_http_url}/blob/{branch}/{file}"

    @env.macro
    def asset_link(file: str, title: str | None = None, raw: bool = False) -> str:
        url = asset_url(file, raw)
        title = title if title is not None else path.basename(file)

        return f"<a href={url}>{title}</a>"

    @env.macro
    def release_name(target: str = release) -> str:
        return target

    @env.macro
    def release_url(target: str = release) -> str:
        if target == 'latest':
            return f"{repo_http_url}/releases/latest"
        return f"{repo_http_url}/releases/tag/{quote(target, safe='')}"

    @env.macro
    def release_asset_url(asset: str, target: str = release) -> str:
        if target == "latest":
            return f"{repo_http_url}/releases/latest/download/{quote(asset)}"
        return f"{repo_http_url}/releases/download/{quote(target, safe='')}/{quote(asset)}"

    @env.macro
    def helm_chart_download() -> str:
        chart = load_release_manifest().get('chart')
        if chart is None:
            return f'Find packaged charts on [the release page]({release_url()}).'
        label = f'Download the Bifröst Helm chart for {chart["version"]}'
        return f'[{label}]({release_asset_url(chart["asset"])})'

    @env.macro
    def source_bundle_download(prepared_webui: bool = False) -> dict | None:
        manifest = load_release_manifest()
        name = manifest.get('sourceWithWebUIBundle' if prepared_webui else 'sourceBundle')
        if not name:
            return None
        return {
            'name': name,
            'url': release_asset_url(name),
            'checksum_url': release_asset_url(manifest['checksumAsset']),
            'prepared_webui': prepared_webui,
            'label': 'Prepared WebUI (Go only)' if prepared_webui else 'Complete (Go + Bun)',
        }

    @env.macro
    def source_downloads(prepared_webui: bool | None = None) -> str:
        bundle = source_bundle_download() if prepared_webui is not True else None
        prepared = source_bundle_download(prepared_webui=True) if prepared_webui is not False else None
        choices = []
        if bundle:
            choices.append(f'Download [the complete source bundle]({bundle["url"]}) to rebuild the frontend with Go and Bun.')
        if prepared:
            choices.append(f'Download [the source bundle with prepared WebUI]({prepared["url"]}) to build without Bun; Go rebuilds the backend and WASM.')
        if choices:
            checksum_url = (bundle or prepared)['checksum_url']
            return ' '.join(choices) + f" Find each archive's expected hash in [the release's SHA-256 checksums]({checksum_url})."
        if pos.getenv('RELEASE_MANIFEST_FILE'):
            return f'No source bundle is published for this release. Browse [the release page]({release_url()}).'
        # A local, unversioned preview cannot know the versioned asset filename.
        # Published documentation always takes its exact name from the manifest.
        return f'[Choose a release]({release_url()}) to get its source bundle and exact download commands.'

    def inline_download_icon(filename: str, width: int = 16) -> str:
        root = ElementTree.fromstring((download_icons / filename).read_text(encoding='utf-8'))
        # Inline icons inherit the actual page/link colour, not the OS theme.
        # Their labelled wrapper owns the tooltip and accessible name. An SVG
        # title would also trigger a second, native tooltip beside Material's.
        for tag in ('style', 'title', 'desc'):
            for child in root.findall(f'{{{svg_namespace}}}{tag}'):
                root.remove(child)
        for attribute in ('aria-label', 'aria-labelledby', 'aria-describedby'):
            root.attrib.pop(attribute, None)
        root.set('width', str(width))
        root.set('height', '16')
        root.set('class', 'distribution-icon')
        root.set('data-icon', filename)
        root.set('focusable', 'false')
        root.set('role', 'presentation')
        root.set('aria-hidden', 'true')
        # SVG formatting must not introduce new rows when an icon is embedded
        # in a Markdown table cell (for example between edition support icons).
        for element in root.iter():
            if element.text is not None and not element.text.strip():
                element.text = None
            if element.tail is not None and not element.tail.strip():
                element.tail = None
        return ElementTree.tostring(root, encoding='unicode')

    def icon_link(filename: str, label: str, url: str) -> str:
        escaped = html.escape(label, quote=True)
        return (f'<a href="{html.escape(url, quote=True)}" title="{escaped}" aria-label="{escaped}">'
                f'{inline_download_icon(filename)}</a>')

    def described_marker(filename: str, label: str) -> str:
        escaped = html.escape(label, quote=True)
        return (f'<span class="distribution-unavailable" role="img" title="{escaped}" '
                f'aria-label="{escaped}" data-supported="none">{inline_download_icon(filename)}</span>')

    def unavailable_icon(target_os: Os, arch: str, edition: str) -> str:
        label = f'Bifröst is not available as {edition.title()} edition on {target_os.display_name} {arch}'
        return described_marker('unavailable.svg', label)

    def package_entries(variant: dict) -> list:
        entries = []
        for subject in ('deb', 'rpm', 'archlinux', 'apk', 'installer', 'archive'):
            name = variant.get(subject)
            if not name:
                continue
            suffix = ('archlinux' if name.endswith('.pkg.tar.zst') else
                      'tgz' if name.endswith('.tar.gz') else name.rsplit('.', 1)[-1])
            if suffix not in ('msi', 'pkg', 'zip', 'tgz', 'deb', 'rpm', 'archlinux', 'apk'):
                raise ValueError(f'unsupported release package format {name}')
            format = 'Arch' if suffix == 'archlinux' else suffix.upper()
            kind = 'installer' if format in ('MSI', 'PKG') else 'package'
            description = f'Bifröst {variant["edition"].title()} {format} {kind} for {Os(variant["os"]).display_name} {variant["architecture"]}'
            entries.append((subject, name, suffix + '.svg', format + ' ' + kind, description))
        return entries

    def edition_downloads(target_os: Os, arch: str, edition: str, variant: dict, slots: int) -> str:
        icons = [
            icon_link(filename, 'Download ' + description, release_asset_url(name))
            for _, name, filename, _, description in package_entries(variant)
        ]
        if not icons:
            icons = [unavailable_icon(target_os, arch, edition)]
        padding = inline_download_icon('empty.svg', width=(slots - len(icons)) * 8) if len(icons) < slots else ''
        return (f'<span class="distribution-edition" data-edition="{edition}">'
                f'{padding}{"".join(icons)}{padding}</span>')

    @env.macro
    def download_matrix(os: Os | str | None = None) -> str:
        manifest = load_release_manifest()
        oses = [Os(os)] if os is not None else list(Os)
        variants = {(v['os'], v['architecture'], v['edition']): v for v in manifest['variants']}
        slots = {o: max([1] + [len(package_entries(v)) for v in manifest['variants'] if v['os'] == o.value]) for o in oses}
        result = ('<table data-kind="download_matrix" data-downloads="true">'
                  '<thead><tr><th scope="col" align="left">Architecture</th>')
        result += ''.join(f'<th scope="col" align="center">{o.display_name}</th>' for o in oses)
        result += '</tr></thead><tbody>'
        for arch in Arch:
            if not any((o.value, arch.value, e.value) in variants for o in oses for e in EditionKind):
                continue
            result += f'<tr><td><code>{arch.value}</code></td>'
            for target_os in oses:
                halves = [
                    edition_downloads(target_os, arch.value, e.value,
                                      variants.get((target_os.value, arch.value, e.value), {}), slots[target_os])
                    for e in EditionKind
                ]
                result += ('<td align="center"><span class="distribution-editions">'
                           + inline_download_icon('separator.svg').join(halves) + '</span></td>')
            result += '</tr>'
        bundles = [
            (source_bundle_download(), 'source.svg', 'Download complete TZST source bundle (Go + Bun; all platforms)'),
            (source_bundle_download(prepared_webui=True), 'source-webui.svg',
             'Download TZST source bundle with prepared WebUI (no Bun; all platforms)'),
        ]
        links = [icon_link(filename, description, bundle['url'])
                 for bundle, filename, description in bundles if bundle]
        if links:
            result += (
                '<tr data-kind="source-bundle"><th scope="row">Source</th>'
                f'<td colspan="{len(oses)}" align="center">'
                + ''.join(links) + '</td></tr>'
            )
        return result + '</tbody></table>'

    def sbom_icons(variant: dict, subject: str, description: str) -> str:
        sboms = variant.get('sboms', {}).get(subject, {})
        result = ''
        for key, filename, format in [('spdx', 'spdx.svg', 'SPDX'), ('cycloneDx', 'cyclonedx.svg', 'CycloneDX')]:
            name = sboms.get(key)
            content = (icon_link(filename, f'Download {format} SBOM for {description}', release_asset_url(name))
                       if name else described_marker('unavailable.svg', f'No {format} SBOM is available for {description}'))
            result += content
        return result

    def sbom_links(variant: dict, subject: str, description: str) -> str:
        return f'<td><span class="distribution-sboms">{sbom_icons(variant, subject, description)}</span></td>'

    @env.macro
    def package_downloads(os: Os | str | None = None) -> str:
        manifest = load_release_manifest()
        oses = [Os(os)] if os is not None else list(Os)
        variants = {(v['os'], v['architecture'], v['edition']): v
                    for v in manifest['variants'] if Os(v['os']) in oses}
        formats = {}
        for key, variant in variants.items():
            for entry in package_entries(variant):
                format = entry[2].removesuffix('.svg')
                formats.setdefault(format, {})[key] = entry

        tables = []
        for format, label in [('deb', 'DEB'), ('rpm', 'RPM'), ('archlinux', 'Arch'),
                              ('apk', 'APK'), ('pkg', 'PKG'), ('msi', 'MSI'),
                              ('tgz', 'TGZ'), ('zip', 'ZIP')]:
            if format not in formats:
                continue
            entries = formats[format]
            table = (f'<table data-kind="package_downloads" data-format="{format}"><thead><tr>'
                     + ('<th>Platform</th>' if os is None else '')
                     + '<th>Architecture</th><th>Download</th><th>SBOMs</th></tr></thead><tbody>')
            for target_os in oses:
                for arch in Arch:
                    keys = [(target_os.value, arch.value, edition.value) for edition in EditionKind]
                    if not any(key in entries for key in keys):
                        continue
                    table += '<tr>' + (f'<td>{target_os.display_name}</td>' if os is None else '')
                    table += f'<td><code>{arch.value}</code></td>'
                    for column in ('download', 'sboms'):
                        halves = []
                        for key in keys:
                            entry = entries.get(key)
                            if entry:
                                subject, name, filename, _, description = entry
                                content = (icon_link(filename, 'Download ' + description, release_asset_url(name))
                                           if column == 'download' else sbom_icons(variants[key], subject, description))
                            else:
                                content = described_marker(
                                    'unavailable.svg',
                                    f'No {label} package is available for Bifröst {key[2].title()} on {target_os.display_name} {arch.value}',
                                )
                            halves.append(f'<span class="distribution-edition" data-edition="{key[2]}">{content}</span>')
                        table += (f'<td data-kind="{column}"><span class="distribution-editions">'
                                  + inline_download_icon('separator.svg').join(halves) + '</span></td>')
                    table += '</tr>'
            tables.append((label, table + '</tbody></table>'))
        if len(tables) == 1:
            return tables[0][1]
        return '\n\n'.join(f'=== "{label}"\n\n    {table}' for label, table in tables)

    @env.macro
    def image_downloads() -> str:
        manifest = load_release_manifest()
        result = ('<table data-kind="image_downloads"><thead><tr>'
                  '<th>Platform</th><th>Architecture</th><th>Edition</th>'
                   '<th>Image reference</th><th>SBOM</th></tr></thead><tbody>')
        for variant in manifest['variants']:
            image = variant.get('image')
            if image is None:
                continue
            reference, tag = resolve_container_image_reference(image, manifest.get('registry', repo_container_uri))
            description = f'Bifröst {variant["edition"].title()} container image for {Os(variant["os"]).display_name} {variant["architecture"]}'
            label = html.escape('Copy the image reference for ' + description, quote=True)
            attributes = (
                f' data-reference="{html.escape(reference, quote=True)}" '
                'onclick="if (!navigator.clipboard || !window.isSecureContext) return true; '
                'event.preventDefault(); try { navigator.clipboard.writeText(this.dataset.reference)'
                '.catch(function () { window.location.assign(this.href); }.bind(this)); } '
                'catch (_) { window.location.assign(this.href); } return false;"')
            result += (f'<tr><td>{Os(variant["os"]).display_name}</td><td><code>{html.escape(variant["architecture"])}</code></td>'
                       f'<td>{html.escape(variant["edition"].title())}</td>'
                       f'<td><a href="{html.escape(container_packages_url(tag), quote=True)}" title="{label}" '
                       f'aria-label="{label}"{attributes}><code>{html.escape(reference)}</code></a></td>'
                       + sbom_links(variant, 'image', description) + '</tr>')
        return result + '</tbody></table>'

    @env.macro
    def compliance_matrix(packaging: str | Packaging = Packaging.archive) -> str:
        return package_downloads() if Packaging(packaging) == Packaging.archive else image_downloads()

    @env.macro
    def rel_file_path(in_path: str, start: str) -> str:
        return path.relpath(in_path, path.dirname(start))

    @env.macro
    def compatibility(
            supported: bool | None = False,
            label: str | None = None,
            os: Os | str | None = None
    ) -> str:
        title = None
        if label is not None:
            title = f"Bifröst {label.title()}" if label in ('generic', 'extended') else label
        if os is not None:
            if type(os) is str:
                os = Os[os]

            title = f"{title} on {os.display_name}" if title is not None else f"Bifröst on {os.display_name}"

        if supported is None:
            return f":octicons-circle-24:{{. data-supported=none title='{f"{title} is not supported" if title is not None else "Not supported"}'}}"
        elif supported:
            return f":octicons-check-circle-24:{{. data-supported=true title='{f"{title} is supported" if title is not None else "Supported"}'}}"
        else:
            return f":octicons-x-circle-24:{{. data-supported=false title='{f"{title} is not supported" if title is not None else "Not supported"}'}}"

    @env.macro
    def compatibility_editions(
            generic: bool | None = False,
            extended: bool | None = False,
            os: Os | str | None = None
    ) -> str:
        if os is None:
            return compatibility(generic, "generic") + inline_download_icon('separator.svg') + compatibility(extended, "extended")
        else:
            if type(os) is str:
                os = Os[os]

            files: Files = env.variables.files
            slug = 'macos' if os == Os.darwin else os.value
            file: File = files.get_file_from_path(f"setup/{slug}.md")
            dst = PurePath(path.relpath(file.src_path, path.dirname(env.page.file.src_path)))
            def edition_support(value: bool | None, edition: str) -> str:
                icon = compatibility(value, edition, os)
                return icon if value is None else f"[{icon}]({dst.as_posix()}#{edition})"
            return (edition_support(generic, 'generic') + inline_download_icon('separator.svg')
                    + edition_support(extended, 'extended'))

    minimum_version_sequence = 0

    @env.macro
    def minimum_version(version: str, tested_with: str) -> str:
        nonlocal minimum_version_sequence
        minimum_version_sequence += 1
        identifier = f"minimum-version-note-{minimum_version_sequence}"
        note = (
            f"Expected minimum version {version}, not a verified lower bound. "
            f"Tested with {tested_with}"
        )
        escaped_note = html.escape(note, quote=True)
        label = html.escape(f"Expected minimum version {version}: show test coverage", quote=True)
        return (
            f'<code>{html.escape(version)}</code> '
            f'<button type="button" class="minimum-version-note" data-hint-type="minimum-version" '
            f'title="{escaped_note}" aria-label="{label}" aria-describedby="{identifier}" '
            f'popovertarget="{identifier}">:material-asterisk:</button>'
            f'<span id="{identifier}" class="minimum-version-popover" role="note" '
            f'popover="auto">{escaped_note}</span>'
        )

    def cli_reference(destination: str) -> str:
        filename, separator, fragment = destination.partition('#')
        relative = PurePath(path.relpath(filename, path.dirname(env.page.file.src_path))).as_posix()
        return f"{relative}{separator}{fragment}"

    @env.macro
    def cli_syntax(
            command: str,
            arguments: str = "[flags]",
            remote: bool = False,
            flag_prefix: str | None = None,
            flags_link: str | None = None,
            argument_links: dict[str, str] | None = None,
    ) -> str:
        def linked_code(label: str, destination: str) -> str:
            return f"[`{label}`]({destination})"

        target = cli_reference("reference/cli/management.md#select-a-target")
        prefix = command.replace(' ', '-') if flag_prefix is None else flag_prefix
        flags_link = flags_link or f"#{prefix}-flags"
        argument_links = argument_links or {}
        parts = command.split()
        result = [linked_code('bifroest', cli_reference('reference/cli/index.md'))]
        if remote:
            result.append(linked_code('@target', target))
        for index, part in enumerate(parts):
            if index == len(parts) - 1:
                result.append(f"`{part}`")
                continue
            parent = f"reference/cli/{'/'.join(parts[:index + 1])}/index.md"
            if env.variables.files.get_file_from_path(parent) is None:
                parent = f"reference/cli/{'/'.join(parts[:index])}/index.md#{part}"
            result.append(linked_code(part, cli_reference(parent)))

        def literal(value: str) -> str:
            return html.escape(value).replace('[', r'\[').replace(']', r'\]')

        tokens = re.compile(r'\[flags\]|\[@target\]|<(?P<required>[^>]+)>|\[(?P<optional>[A-Za-z][A-Za-z0-9-]*)\]|(?P<flag>--[A-Za-z][A-Za-z0-9.-]*)')
        suffix = []
        start = 0
        for match in tokens.finditer(arguments):
            suffix.append(literal(arguments[start:match.start()]))
            token = match.group(0)
            if token == '[flags]':
                suffix.append(r'\[' + linked_code('flags', flags_link) + r'\]')
            elif token == '[@target]':
                suffix.append(r'\[' + linked_code('@target', target) + r'\]')
            elif match.group('flag'):
                name = token[2:]
                suffix.append(linked_code(token, f"#{prefix}-flag-{name}"))
            else:
                name = match.group('required') or match.group('optional')
                link = linked_code(name, argument_links.get(name, f"#argument-{name}"))
                suffix.append(f"&lt;{link}&gt;" if match.group('required') else r'\[' + link + r'\]')
            start = match.end()
        suffix.append(literal(arguments[start:]))
        result.append(''.join(suffix))
        return '<div class="cli-syntax" markdown="span">\n' + ' '.join(result).rstrip() + '\n</div>'

    @env.macro
    def cli_availability(
            linux: bool = True,
            darwin: bool = True,
            windows: bool = True,
            local: bool = True,
            remote: bool = False,
            direct_ssh: bool = False,
    ) -> str:
        local_link = cli_reference('reference/cli/usage.md#execution-modes')
        remote_link = cli_reference('reference/cli/management.md#select-a-target')
        ssh_link = cli_reference('reference/cli/management.md#direct-ssh')
        return (
            f"| {Os.linux.display_name} | {Os.darwin.display_name} | {Os.windows.display_name} |\n"
            "| --- | --- | --- |\n"
            f"| {compatibility_editions(linux, linux, 'linux')} "
            f"| {compatibility_editions(darwin, None, 'darwin')} "
            f"| {compatibility_editions(windows, None, 'windows')} |\n\n"
            "### Invocation modes\n\n"
            f"| [Local CLI]({local_link}) | [`@target`]({remote_link}) | [Direct SSH]({ssh_link}) |\n"
            "| --- | --- | --- |\n"
            f"| {compatibility(local, 'Local CLI')} "
            f"| {compatibility(remote, '@target')} "
            f"| {compatibility(direct_ssh, 'Direct SSH')} |\n"
        )

    @env.macro
    def is_binary_supported(o: Os | str, arch: Arch | str, kind: EditionKind | str) -> bool:
        return support_matrix.is_binary_supported(o, arch, kind)

    @env.macro
    def is_image_supported(o: Os | str, arch: Arch | str, kind: EditionKind | str) -> bool:
        return support_matrix.is_image_supported(o, arch, kind)

    @env.macro
    def compatibility_matrix(
            os: Os | None = None,
            packaging: str | Packaging | None = None,
            downloads: bool = False,
    ) -> str:
        if type(packaging) is str:
            packaging = Packaging[packaging]

        if downloads:
            if packaging != Packaging.archive:
                raise ValueError("download links require archive packaging")
            return download_matrix(os)

        result = '<table markdown="1" data-kind="compatibility_matrix"><thead markdown="1">'
        result += f'<tr markdown="1"><th{' rowspan="2"' if packaging is None else ''}>Architecture</th>'
        if os is not None:
            result += f'<th{' colspan="2"' if packaging is None else ''} markdown="span">{dist(os)}</th>'
        else:
            for osv in Os:
                result += f'<th{' colspan="2"' if packaging is None else ''} markdown="span">{dist(osv)}</th>'
        result += "</tr>"

        if packaging is None:
            result += '<tr>'
            if os is not None:
                result += '<th>Binary</th><th>Image</th>'
            else:
                for _ in Os:
                    result += '<th>Binary</th><th>Image</th>'
            result += '</tr>'

        result += '</thead><tbody markdown="1">'

        for arch in Arch:

            if os is not None:
                generic = support_matrix.lookup(os, arch, EditionKind.generic)
                extended = support_matrix.lookup(os, arch, EditionKind.extended)

                if (generic and (generic.binary_supported or generic.image_supported)) or (extended and (extended.binary_supported or extended.image_supported)):
                    result += f'<tr markdown="1"><td markdown="span">`{arch.value}`</td>'

                    if packaging == Packaging.archive or packaging is None:
                        result += f'<td markdown="span">{compatibility_editions(True if generic and generic.binary_supported else None, True if extended and extended.binary_supported else None, os)}</td>'
                    if packaging == Packaging.image or packaging is None:
                        result += f'<td markdown="span">{compatibility_editions(True if generic and generic.image_supported else None, True if extended and extended.image_supported else None, os)}</td>'

                    result += '</tr>'

            else:
                result += f'<tr markdown="1"><td markdown="span">`{arch.value}`</td>'

                for osv in Os:
                    generic = support_matrix.lookup(osv, arch, EditionKind.generic)
                    extended = support_matrix.lookup(osv, arch, EditionKind.extended)
                    if packaging == Packaging.archive or packaging is None:
                        result += f'<td markdown="span">{compatibility_editions(True if generic and generic.binary_supported else None, True if extended and extended.binary_supported else None, osv)}</td>'
                    if packaging == Packaging.image or packaging is None:
                        result += f'<td markdown="span">{compatibility_editions(True if generic and generic.image_supported else None, True if extended and extended.image_supported else None, osv)}</td>'

                result += '</tr>'

        result += '</tbody>'
        result += '</table>'

        return result

    @env.macro
    def dist(os: Os | str, edition: EditionKind | str | None = None) -> str:
        if type(os) is str:
            os = Os[os]
        if type(edition) is str:
            edition = EditionKind[edition]

        files: Files = env.variables.files
        slug = 'macos' if os == Os.darwin else os.value
        file: File = files.get_file_from_path(f"setup/{slug}.md")
        dst = PurePath(path.relpath(file.src_path, path.dirname(env.page.file.src_path)))
        if edition is None:
            return f"[{os.display_name}]({dst.as_posix()}){{. class=dist-ref}}"
        else:
            return f"[{os.display_name} {edition.value.title()}]({dst.as_posix()}#{edition.name}){{. class=dist-edition-ref}}"

    @env.macro
    def else_ref() -> str:
        return "<span class=\"else-ref\">anything else</span>"

    @env.macro
    def escape_html(given: str) -> str:
        return str(given.encode('ascii', 'xmlcharrefreplace'), 'UTF-8')

    @env.macro
    def type_of(given):
        return type(given)
