#!/bin/sh
set -eu

script_dir=${0%/*}
[ "$script_dir" != "$0" ] || script_dir=.
CDPATH='' cd -P -- "$script_dir"

if [ ! -f source-bundle.json ] || [ ! -d vendor ]; then
    printf '%s\n' 'Extract a complete offline source bundle before running build.sh.' >&2
    exit 1
fi

tools=go
if [ ! -f offline/webui-build.json ]; then tools="$tools bun"; fi
for tool in $tools; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'Missing required tool: %s. See source-bundle.md; no tools are downloaded.\n' "$tool" >&2
        exit 1
    fi
done

export BIFROEST_TARGET_GOOS="${BIFROEST_TARGET_GOOS:-${GOOS:-}}"
export BIFROEST_TARGET_GOARCH="${BIFROEST_TARGET_GOARCH:-${GOARCH:-}}"
export BIFROEST_TARGET_GOARM="${BIFROEST_TARGET_GOARM:-${GOARM:-}}"
unset GOOS GOARCH GOARM GOARM64 GOAMD64 GO386 GORISCV64 GOPPC64
export GOENV=off GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0
export GOPROXY=off GOSUMDB=off GOFLAGS='-mod=vendor -buildvcs=false'

exec go run -mod=vendor -buildvcs=false ./cmd/build-single "$@"
