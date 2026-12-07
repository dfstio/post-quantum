#!/usr/bin/env bash
# pqse demo: an ML-DSA-87 key in the Secure Enclave, Touch ID, seven verifiers.
#
# Every step is a real pqse (or openssl) command, printed before it runs, with its exit code.
# Run it on a Mac with macOS 26 or later and Touch ID, from a logged-in GUI session (not over
# SSH). It builds pqse in release mode, uses a throwaway key directory (deleted at the end), and
# asks for Touch ID a few times.
#
#   scripts/demo.sh             full demo (you answer Touch ID and password dialogs)
#   scripts/demo.sh --no-touch  only the steps that need nobody at the Mac
set -euo pipefail

touch=1
case "${1:-}" in
"") ;;
--no-touch) touch=0 ;;
*)
	echo "usage: $0 [--no-touch]" >&2
	exit 2
	;;
esac
# The full demo opens dialogs and announces each one; without a terminal nobody would see that.
if ((touch)) && [[ ! -t 0 ]]; then
	echo "$0: the full demo opens Touch ID and password dialogs and waits for you before each one." >&2
	echo "Run it from a terminal, or add --no-touch for the steps that need nobody at the Mac." >&2
	exit 2
fi

cd "$(dirname "$0")/.."
cargo build --release --locked -p pqse
# Where Cargo put the binary: CARGO_TARGET_DIR or build.target-dir can move it.
target_dir="$(cargo metadata --format-version 1 --no-deps --locked | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
pqse_bin="${target_dir:-$PWD/target}/release/pqse"
if [[ ! -x "$pqse_bin" ]]; then
	echo "$0: $pqse_bin not found after the build" >&2
	exit 2
fi
pqse() { "$pqse_bin" "$@"; }

PQSE_KEYSTORE="$(mktemp -d -t pqse-demo-keys)"
export PQSE_KEYSTORE
work="$(mktemp -d -t pqse-demo)"
trap 'rm -rf "$PQSE_KEYSTORE" "$work"' EXIT
cd "$work"

bold=$'\e[1m'
dim=$'\e[2m'
reset=$'\e[0m'
say() { printf '\n%s# %s%s\n' "$bold" "$*" "$reset"; }
# Shows a command, runs it, shows its exit code. A non-zero exit does not stop the demo: some
# steps are meant to fail.
run() {
	printf '%s$ %s%s\n' "$bold" "$*" "$reset"
	set +e
	"$@"
	local rc=$?
	set -e
	printf '%s(exit %d)%s\n' "$dim" "$rc" "$reset"
}
pause() { if [[ -t 0 ]]; then read -r -p $'\n'"$* [Enter] " _; fi; }

openssl_bin=""
for c in "${PQSE_OPENSSL:-}" /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl openssl; do
	[[ -n "$c" ]] || continue
	v="$("$c" version 2>/dev/null)" || continue
	if [[ "$v" =~ ^OpenSSL\ 3\.([5-9]|[1-9][0-9]) || "$v" =~ ^OpenSSL\ ([4-9]|[1-9][0-9])\. ]]; then
		openssl_bin="$c"
		break
	fi
done

say "This Mac: the Secure Enclave, Touch ID, and the implementations that check signatures"
run pqse info

say "Two keys inside the Secure Enclave: 'alice' needs Touch ID to sign, 'bob' needs nothing"
run pqse keygen alice --auth touch-id
run pqse keygen bob --auth none

say "Can they sign without Touch ID? Asked silently: no dialog can appear"
run pqse touchid-check bob
run pqse touchid-check alice

if ((touch)); then
	pause "Next: a dialog asks for your login PASSWORD (type it, do NOT touch the sensor), then a Touch ID dialog (touch the sensor)."
	say "Can a password stand in for Touch ID? Then a real touch"
	run pqse touchid-check alice --interactive
	signer=alice
else
	signer=bob
fi

say "Sign an order with '$signer' inside the Secure Enclave (context string \"demo\")"
printf 'pay 10 to carol' >order.txt
if ((touch)); then pause "Next: touch the sensor to sign (the dialog names the message's size and digest)."; fi
run pqse sign "$signer" --in order.txt --context demo --out order.sig

say "Verify it with every implementation"
run pqse verify --key "$signer" --in order.txt --context demo --sig order.sig

say "The same signature on a forged order"
printf 'pay 99 to carol' >forged.txt
run pqse verify --key "$signer" --in forged.txt --context demo --sig order.sig

if [[ -n "$openssl_bin" ]]; then
	say "OpenSSL reads the exported public key and checks the signature on its own"
	run pqse pubkey "$signer" --out "$signer.pem"
	run "$openssl_bin" pkeyutl -verify -pubin -inkey "$signer.pem" -rawin -in order.txt -sigfile order.sig \
		-pkeyopt "hexcontext-string:$(printf demo | xxd -p)"
else
	say "(OpenSSL 3.5 or later not found: skipping the OpenSSL step; brew install openssl@3)"
fi

if ((touch)); then
	pause "Next: ONE touch, then 1000 signatures without another dialog."
	say "One authentication, then 1000 signatures, each checked by CryptoKit and the five Rust implementations"
else
	say "1000 signatures with '$signer' (it needs no authentication), each checked by CryptoKit and the five Rust implementations"
fi
run pqse stress "$signer" -n 1000

say "The keys (the key directory is deleted when the demo ends)"
run pqse list
