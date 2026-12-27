#!/usr/bin/env bash
# Print the trust-anchor digests from an Official Journal notice.
#
# `EU_LOTL_ANCHOR` in crates/dpp-seal/src/trustlist/anchor.rs pins the SHA-256
# digests of the certificates allowed to sign the EU list of trusted lists. They
# come from an Official Journal notice. This reads a saved copy of a notice and
# prints the lines to paste there. (Certificates changed by a pivot list instead
# are in that list, not in a notice: docs/governance/RELEASE.md.)
#
# The notice carries each certificate in PEM in its Annex, and prints the digests
# in its text. The digests here are computed from the certificates, and the run
# fails unless they are exactly the ones the notice prints, so neither a damaged
# copy nor a changed layout can produce a pin that looks right.
#
# The notice is read from a file, not fetched: EUR-Lex answers a script with an
# empty page. Open it in a browser and save it as PDF, HTML or text. A PDF needs
# `pdftotext` (poppler-utils).
#
# Usage: bash scripts/lotl-anchor.sh <saved notice>
set -euo pipefail

notice="${1:?usage: lotl-anchor.sh <saved notice: PDF, HTML or text>}"

fail() {
  printf 'lotl-anchor: %s\n' "$1" >&2
  exit 1
}

[ -f "$notice" ] || fail "no such file: $notice"

if [ "$(head -c 5 "$notice")" = "%PDF-" ]; then
  text="$(pdftotext -layout "$notice" - 2> /dev/null)" \
    || fail "cannot read the PDF $notice (is pdftotext installed?)"
else
  text="$(awk '{ gsub(/<[^>]*>/, "\n"); gsub(/&nbsp;/, " "); print }' "$notice")"
fi

# One line of base64 per certificate. A PDF puts page headers and footers inside a
# certificate that runs over a page, so only lines that are nothing but base64
# count. The comparison below catches a line dropped or kept wrongly.
certificates="$(awk '
  /-----BEGIN CERTIFICATE-----/ { inside = 1; body = ""; next }
  /-----END CERTIFICATE-----/   { if (inside) print body; inside = 0; next }
  inside { sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, "") }
  inside && /^[A-Za-z0-9+\/]+=*$/ { body = body $0 }
' <<< "$text")"
[ -n "$certificates" ] || fail "no PEM certificate in $notice"

computed=""
lines=""
while IFS= read -r body; do
  digest="$(printf '%s' "$body" | openssl base64 -d -A | openssl dgst -sha256 -binary | openssl base64 -A)"
  expires="$(printf '%s' "$body" | openssl base64 -d -A | openssl x509 -inform DER -noout -enddate 2> /dev/null)" \
    || fail "a certificate in $notice cannot be read, so the copy is damaged"
  computed+="$digest"$'\n'
  lines+="        \"$digest\", // ${expires/notAfter=/expires }"$'\n'
done <<< "$certificates"

printed="$(grep -oE 'SHA-256 digest \(Base64\) value:[[:space:]]*[A-Za-z0-9+/]{43}=' <<< "$text" \
  | grep -oE '[A-Za-z0-9+/]{43}=$' || true)"
[ -n "$printed" ] || fail "$notice prints no Base64 SHA-256 digest to check the certificates against"

if [ "$(printf '%s' "$computed" | sort)" != "$(sort <<< "$printed")" ]; then
  fail "the digests of the certificates are not the ones the notice prints. Pin nothing from this copy."
fi

printf '%s' "$lines"
printf 'lotl-anchor: %s certificates, each with the digest the notice prints.\n' \
  "$(wc -l <<< "$certificates" | tr -d ' ')" >&2
