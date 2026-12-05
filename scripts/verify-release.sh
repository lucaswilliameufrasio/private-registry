#!/usr/bin/env bash
# Run locally from the candidate checkout. Redirect output outside the checkout.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
revision=$(git rev-parse HEAD)
check_source() {
    if [[ $(git rev-parse HEAD) != "$revision" ||
          -n $(git status --porcelain --untracked-files=no) ||
          -n $(git ls-files --others --directory) ]]; then
        echo "Release validation requires a clean checkout of $revision." >&2
        exit 1
    fi
}

check_source
printf 'Validating %s locally with %s\n' "$revision" "$(go version)"
: "${BROWSER_TEST_CHROMIUM:?provide the Chromium executable for the browser journey}"
if [[ ! -x "$BROWSER_TEST_CHROMIUM" ]]; then
    echo 'BROWSER_TEST_CHROMIUM must name an executable.' >&2
    exit 1
fi
export OCI_TEST_DOCKER=1
make build-arm64 verify
go test -p=1 -race -count=1 ./...
check_source
printf 'Local release checks passed: %s\n' "$revision"
