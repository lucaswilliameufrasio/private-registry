#!/usr/bin/env bash
# Run locally from the candidate checkout. Redirect output outside the checkout.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
revision=$(git rev-parse HEAD)
check_source() {
    local head tracked untracked index_flags
    head=$(git rev-parse HEAD)
    tracked=$(git status --porcelain --untracked-files=no)
    untracked=$(git ls-files --others --directory)
    index_flags=$(git ls-files -v)
    if [[ $head != "$revision" || -n $tracked || -n $untracked ]]; then
        echo "Release validation requires a clean checkout of $revision." >&2
        exit 1
    fi
    if grep -q '^[a-zS] ' <<< "$index_flags"; then
        echo 'Release validation requires clearing assume-unchanged and skip-worktree flags.' >&2
        exit 1
    fi
}

check_source
: "${BROWSER_TEST_CHROMIUM:?provide the Chromium executable for the browser journey}"
BROWSER_TEST_CHROMIUM=$(realpath -- "$BROWSER_TEST_CHROMIUM")
if [[ ! -f "$BROWSER_TEST_CHROMIUM" || ! -x "$BROWSER_TEST_CHROMIUM" ]]; then
    echo 'BROWSER_TEST_CHROMIUM must name an executable.' >&2
    exit 1
fi
export BROWSER_TEST_CHROMIUM

source_dir=$(mktemp -d "${TMPDIR:-/tmp}/registry-release-verify.XXXXXXXX")
trap 'rm -rf -- "$source_dir"' EXIT
git archive "$revision" | tar -xf - -C "$source_dir"
(
    cd "$source_dir"
    export GOENV=off GOTOOLCHAIN=local GOWORK=off GOFLAGS='' OCI_TEST_DOCKER=1
    expected_toolchain=$(awk '$1 == "toolchain" { print $2 }' go.mod)
    actual_toolchain=$(go env GOVERSION)
    if [[ -z $expected_toolchain || $actual_toolchain != "$expected_toolchain" ]]; then
        printf 'Release validation requires toolchain %s from go.mod; found %s.\n' \
            "${expected_toolchain:-missing}" "$actual_toolchain" >&2
        exit 1
    fi
    printf 'Validating %s locally with %s\n' "$revision" "$actual_toolchain"
    make build-arm64 verify
    go test -p=1 -race -count=1 ./...
)
check_source
printf 'Local release checks passed: %s\n' "$revision"
