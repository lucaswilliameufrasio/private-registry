#!/usr/bin/env bash
set -euo pipefail

if ! command -v mix >/dev/null 2>&1; then
	printf '%s\n' 'Mix/Elixir is required for the Hex integration fixture.' >&2
	exit 1
fi

archives="$(realpath -e -- "${HEX_TEST_MIX_ARCHIVES:-$HOME/.mix/archives}")"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
info="$(cd "$scratch" && env -i PATH="$PATH" HOME="$scratch" \
	MIX_HOME="$scratch" MIX_ARCHIVES="$archives" HEX_HOME="$scratch" \
	HEX_OFFLINE=1 HEX_API_URL=http://127.0.0.1:1 HEX_MIRROR=http://127.0.0.1:1 ELIXIR_ERL_OPTIONS=+fnu \
	ERL_FLAGS='+S 2:2 +SDcpu 1:1 +SDio 1 +A 2' mix hex.info)"
for expected in 'Hex:    2.5.1' 'Elixir: 1.19.5' 'OTP:    28.4'; do
	if ! grep -Fxq -- "$expected" <<<"$info"; then
		printf '%s\n' "$info" >&2
		printf 'Expected pinned Hex test toolchain: %s\n' "$expected" >&2
		exit 1
	fi
done

printf '%s\n' "$info"
