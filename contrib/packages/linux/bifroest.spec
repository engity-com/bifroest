# Template: copr-source.py renders the validated webhook tag before SRPM creation.
# Do not submit this template directly through COPR's URLs source method.
%global upstream_version @UPSTREAM_VERSION@
%global upstream_tag v%{upstream_version}
%global bifroest_edition extended
%global debug_package %{nil}
%global _build_id_links none
# The existing Go builder already strips the executable and records its bytes.
%global __brp_strip %{nil}
%global __brp_strip_comment_note %{nil}
# EL9's default Python remains 3.9; use its parallel, distribution-built 3.12.
%if 0%{?rhel} == 9
%global bifroest_python python3.12
%else
%global bifroest_python python3
%endif

Name:           bifroest
Version:        %{lua:print((rpm.expand("%{upstream_version}"):gsub("-", "~")))}
Release:        1%{?dist}
Summary:        Bifroest SSH server (%{bifroest_edition} edition)
License:        Apache-2.0
URL:            https://bifroest.engity.org
# Rebuilding the JS/CSS requires unpackaged Bun and its frontend-only npm build
# toolchain. Retain the release assets with their npm input sources/licenses;
# all Go/WASM components and their matching runtime metadata are rebuilt here.
Source0:        https://github.com/engity-com/bifroest/releases/download/%{upstream_tag}/bifroest-source-with-webui-bundle.tzst
Source1:        https://github.com/engity-com/bifroest/releases/download/%{upstream_tag}/bifroest-checksums.txt
ExclusiveArch:  i386 i686 x86_64 x86_64_v2 aarch64 riscv64 ppc64le s390x
# COPR prepares one SRPM for all targets, so keep its dependency header portable.
BuildRequires:  (python3 >= 3.12 or python3.12 >= 3.12)
BuildRequires:  golang >= 1.26.9
BuildRequires:  tar
BuildRequires:  zstd
BuildRequires:  gcc
BuildRequires:  glibc-devel >= 2.34
BuildRequires:  pam-devel >= 1.4
Provides:       bifroest-server
Conflicts:      bifroest-extended
Requires:       glibc >= 2.34
Requires:       pam >= 1.4
Requires:       authselect

%description
Bifroest SSH server, built natively from release sources with prepared WebUI.
See the shipped LICENSES and THIRD_PARTY_NOTICES.txt for bundled components.

%prep
%setup -q -c -T -n bifroest-%{version}
expected=$(awk '$2 == "bifroest-source-with-webui-bundle.tzst" { print $1 }' "%{SOURCE1}")
test "${#expected}" -eq 64
printf '%%s  %%s\n' "$expected" "%{SOURCE0}" | sha256sum --check --strict -
tar --zstd -xf "%{SOURCE0}" --no-same-owner

%build
# Native Go and C/PAM development packages come from the buildroot.
# The prepared UI and isolated Go tool vendor trees make this build offline.
%{bifroest_python} contrib/packages/linux/copr-build.py build \
    --version "%{upstream_tag}" --edition "%{bifroest_edition}" \
    --rpm-arch "%{_target_cpu}" --work var/copr

%install
mkdir -p "%{buildroot}"
cp -a var/copr/payload/usr var/copr/payload/etc "%{buildroot}/"

%check
%{bifroest_python} contrib/packages/linux/copr-build.py check \
    --version "%{upstream_tag}" --edition "%{bifroest_edition}" \
    --rpm-arch "%{_target_cpu}" --work var/copr

%post -f %{_builddir}/bifroest-%{version}/contrib/packages/linux/postinstall
%preun -f %{_builddir}/bifroest-%{version}/contrib/packages/linux/preremove
%postun -f %{_builddir}/bifroest-%{version}/contrib/packages/linux/postremove

%files -f var/copr/payload/.rpm-files
