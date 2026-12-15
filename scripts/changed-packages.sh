#!/usr/bin/env bash
# Print the Go packages affected by the current change, one import path per
# line, for `make verify-fast`. A package is affected when it changed or when
# it imports (directly, through its tests, or transitively) a package that did.
#
# Anything that can change behavior everywhere falls back to `./...`: the
# module files, the Makefile, scripts, CI configuration and the shared test
# fixtures. Unknown territory is widened, never narrowed.
#
# BASE selects the comparison point (default origin/main).
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
base=${BASE:-origin/main}
if ! git rev-parse --verify --quiet "$base^{commit}" > /dev/null; then
    echo './...'
    exit 0
fi
fork=$(git merge-base "$base" HEAD)

files=$(
    {
        git diff --name-only "$fork" HEAD
        git diff --name-only HEAD
        git ls-files --others --exclude-standard
    } | sort -u
)
if [[ -z $files ]]; then
    exit 0
fi

if grep -qE '^(go\.mod|go\.sum|Makefile|scripts/|\.github/|\.gitea/|internal/testinfra/|internal/spikes/testinfra/)' <<< "$files"; then
    echo './...'
    exit 0
fi

module=$(go list -m)
changed=$(
    while IFS= read -r file; do
        case $file in
            *.go | */testdata/* | *.sql | */static/* | */embed/*) ;;
            *) continue ;;
        esac
        dir=$(dirname -- "$file")
        [[ -d $dir ]] || continue
        if [[ $dir == . ]]; then
            echo "$module"
        else
            echo "$module/$dir"
        fi
    done <<< "$files" | sort -u
)
if [[ -z $changed ]]; then
    exit 0
fi

# import path | dependencies | test imports, for every package, integration included.
go list -tags=integration -f '{{.ImportPath}}|{{join .Deps " "}} {{join .TestImports " "}} {{join .XTestImports " "}}' ./... |
    awk -F'|' -v changed="$changed" '
        BEGIN {
            count = split(changed, list, "\n")
            for (i = 1; i <= count; i++) {
                if (list[i] != "") { want[list[i]] = 1 }
            }
        }
        {
            path = $1
            if (path in want) { print path; next }
            n = split($2, deps, " ")
            for (i = 1; i <= n; i++) {
                if (deps[i] in want) { print path; break }
            }
        }
    ' | sort -u
