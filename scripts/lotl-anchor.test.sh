#!/usr/bin/env bash
# Prove lotl-anchor.sh prints the digest that is pinned, and refuses a copy of the
# notice whose certificates and printed digests disagree.
#
# The certificate is the real one that signs the EU list of trusted lists, laid
# out as EUR-Lex lays out the notice, so the expected output is a line of
# `EU_LOTL_ANCHOR` itself.
set -euo pipefail

cd "$(dirname "$0")/.."
cert=crates/dpp-seal/tests/fixtures/eu-lotl-signing-cert.der
pinned='4KYg+7Z0c2K7kzrEQWnWdqVTREcWz18xYF8SoiuDlrE='
grep -qF "\"$pinned\"" crates/dpp-seal/src/trustlist/anchor.rs \
  || { echo "FAIL: $pinned is no longer pinned; update this test with the anchor" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# notice <printed digest>: a page with the certificate and that digest.
notice() {
  echo "<p class=\"oj-normal\">SHA-256 digest (Base64) value: $1</p>"
  echo '<p class="oj-normal">-----BEGIN CERTIFICATE-----</p>'
  openssl base64 -in "$cert" | sed 's|.*|<p class="oj-normal">&</p>|'
  echo '<p class="oj-normal">-----END CERTIFICATE-----</p>'
}

refused() {
  if bash scripts/lotl-anchor.sh "$work/$1" > "$work/out" 2> "$work/err"; then
    echo "FAIL: $2 was accepted" >&2
    exit 1
  fi
  [ ! -s "$work/out" ] || { echo "FAIL: $2 still printed digests" >&2; exit 1; }
  grep -qF "$3" "$work/err" || { echo "FAIL: $2 was refused for another reason:" >&2; cat "$work/err" >&2; exit 1; }
}

notice "$pinned" > "$work/good.html"
bash scripts/lotl-anchor.sh "$work/good.html" 2> /dev/null | grep -qF "\"$pinned\", // expires Nov 17" \
  || { echo "FAIL: the pinned digest was not printed" >&2; exit 1; }

# The same page saved as text.
sed 's/<[^>]*>//g' "$work/good.html" > "$work/good.txt"
bash scripts/lotl-anchor.sh "$work/good.txt" 2> /dev/null | grep -qF "\"$pinned\"" \
  || { echo "FAIL: a copy saved as text was not read" >&2; exit 1; }

# The same page as text from a PDF: indented, with a page break inside the certificate.
sed 's/^/      /' "$work/good.txt" | sed '20a\
ELI: http://data.europa.eu/eli/C/2026/1944/oj                     5/12\
EN                                              OJ C, 15.4.2026' > "$work/pages.txt"
bash scripts/lotl-anchor.sh "$work/pages.txt" 2> /dev/null | grep -qF "\"$pinned\"" \
  || { echo "FAIL: a certificate that runs over a page was not read" >&2; exit 1; }

notice 'wGQcT31WxDGxySR0Lbf86cHu99f9ISETonaEhrOrzcU=' > "$work/other-digest.html"
refused other-digest.html "a digest of another certificate" "not the ones the notice prints"

{ cat "$work/good.html"; notice "$pinned" | sed 1d; } > "$work/extra-cert.html"
refused extra-cert.html "a certificate with no printed digest" "not the ones the notice prints"

sed 1d "$work/good.html" > "$work/no-digest.html"
refused no-digest.html "a notice that prints no digest" "prints no Base64 SHA-256 digest"

echo '%PDF-1.7' > "$work/notice.pdf"
refused notice.pdf "a PDF that cannot be read" "cannot read the PDF"

echo 'nothing here' > "$work/empty.txt"
refused empty.txt "a page with no certificate" "no PEM certificate"

echo "lotl-anchor self-test passed"
