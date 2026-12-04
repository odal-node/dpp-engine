#!/usr/bin/env bash
# Self-test for the shadow check in scripts/core-api.sh.
#
# A gate nobody has watched fail is a gate nobody knows works. This one reads two
# source trees and matches types by shape, so it has more ways to be quietly
# wrong than a grep: a normaliser that stops folding case reads every camelCase
# mirror as a different type, and a join that stops looking at wire names misses
# the copy that renames a field. Either leaves the check green over a shadow.
#
# So each case below hands the matcher a small core and a small engine and asserts
# what it reports, and what it must not. No cargo, no nightly, no network: the
# matcher takes its three inputs as files.
set -euo pipefail

# shellcheck source=core-api.sh
source "$(cd "$(dirname "$0")" && pwd)/core-api.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

T=$'\t'
pass=0
fail=0

ok() {
  pass=$((pass + 1))
  echo "ok:   $1"
}
bad() {
  fail=$((fail + 1))
  echo "FAIL: $1" >&2
}

# ── The matcher ──────────────────────────────────────────────────────────────

# What core publishes. `Hidden` is declared in core and reachable by no public
# path, so the engine could not use it.
cat >"$TMP/public.tsv" <<EOF
dpp-domain${T}struct${T}Foo${T}dpp_domain::Foo${T}
dpp-domain${T}enum${T}Level${T}dpp_domain::Level${T}
dpp-domain${T}struct${T}Renamed${T}dpp_domain::Renamed${T}
dpp-domain${T}const${T}URN_PREFIX${T}dpp_domain::URN_PREFIX${T}
dpp-domain${T}struct${T}FieldErr${T}dpp_domain::FieldErr${T}
dpp-domain${T}struct${T}Token${T}dpp_domain::Token${T}
dpp-domain${T}const${T}MAX_RETRIES${T}dpp_domain::MAX_RETRIES${T}
dpp-domain${T}struct${T}Aliased${T}dpp_domain::Aliased${T}
dpp-domain${T}enum${T}Hue${T}dpp_domain::Hue${T}
dpp-domain${T}const${T}LOW_VALUE${T}dpp_domain::LOW_VALUE${T}
EOF

cat >"$TMP/core.tsv" <<EOF
dpp-domain${T}struct${T}Foo${T}f.rs:1${T}product_group,batch_id,identifier
dpp-domain${T}enum${T}Level${T}f.rs:9${T}Model,Batch,Serial
dpp-domain${T}const${T}URN_PREFIX${T}f.rs:20${T}"urn:odal-node:"
dpp-domain${T}struct${T}Hidden${T}f.rs:30${T}alpha,beta,gamma,delta
dpp-domain${T}struct${T}Renamed${T}f.rs:40${T}nothing=none,outside=out,tag
dpp-domain${T}struct${T}FieldErr${T}f.rs:50${T}field,message
dpp-domain${T}struct${T}Token${T}f.rs:60${T}
dpp-domain${T}const${T}MAX_RETRIES${T}f.rs:70${T}10
dpp-domain${T}struct${T}Aliased${T}f.rs:90${T}red=crimson,blue
dpp-domain${T}enum${T}Hue${T}f.rs:100${T}Red=Crimson,Blue
dpp-domain${T}const${T}LOW_VALUE${T}f.rs:110${T}"ab"
EOF

cat >"$TMP/engine.tsv" <<EOF
struct${T}Mirror${T}e.rs:1${T}productGroup,batchId,identifier
struct${T}Foo${T}e.rs:5${T}totally,different
enum${T}Tier${T}e.rs:9${T}Model,Batch,Serial
const${T}URN${T}e.rs:15${T}"urn:odal-node:"
struct${T}Unrelated${T}e.rs:20${T}one,two,three
struct${T}Duplicate${T}e.rs:30${T}alpha,beta,gamma,delta
struct${T}WireCopy${T}e.rs:40${T}none,out,tag
enum${T}Small${T}e.rs:50${T}Model,Batch
const${T}SHORT${T}e.rs:60${T}"ab"
struct${T}Blocker${T}e.rs:70${T}field,message
struct${T}Lopsided${T}e.rs:80${T}field,hint
struct${T}Token${T}e.rs:90${T}
const${T}MAX_RETRIES${T}e.rs:100${T}3
struct${T}AliasPair${T}e.rs:110${T}red,crimson
enum${T}Shade${T}e.rs:120${T}Red,Crimson
EOF

join_shadows "$TMP/public.tsv" "$TMP/core.tsv" "$TMP/engine.tsv" >"$TMP/found.tsv"

# `relation engine-type core-type` for each finding, to assert against.
report="$(awk -F'\t' '{ print $1 " " $4 " " $7 }' "$TMP/found.tsv")"

expect() {
  if grep -qxF "$1" <<<"$report"; then ok "$2"; else bad "$2 (wanted: $1)"; fi
}
refuse() {
  if grep -qF "$1" <<<"$report"; then bad "$2 (found: $1)"; else ok "$2"; fi
}

expect "same-shape Mirror Foo" "a camelCase copy of a snake_case struct is the same shape"
expect "same-name Foo Foo" "a type with core's name is a finding whatever it holds"
expect "same-shape Tier Level" "an enum with core's variants is the same shape"
expect "same-shape WireCopy Renamed" "a member matches core's by the wire name serde gives it"
expect "same-value URN URN_PREFIX" "a constant with a value core already names is a finding"
refuse "Unrelated" "a type that shares nothing is not a finding"
refuse "Duplicate" "a copy of a type core does not publish is not a finding"
refuse "Small" "two variants of three is below the line"
refuse "SHORT" "a short constant value is too common to mean anything, though core holds one"
expect "same-shape Blocker FieldErr" "a two-member type that is exactly core's is a finding"
refuse "Lopsided" "two members of which one is core's is not"
refuse "AliasPair" "two members that both answer to one of core's, with core's other member unmatched, are not a copy"
refuse "Shade" "two variants that both answer to one of core's, with core's other variant unmatched, are not a copy"
expect "same-name Token Token" "a tuple struct with core's name is a finding, though it has no named member"
expect "same-name-other-value MAX_RETRIES MAX_RETRIES" "a short value does not hide a name core owns with another value"

# ── The reader of source ─────────────────────────────────────────────────────
#
# The matcher above is fed rows. What produces them is `shapes`, which reads
# rustfmt-ed source, and a reader that quietly drops a kind of declaration leaves
# the check green over it: a tuple struct named for a core type escaped, once,
# because it was never turned into a row.

cat >"$TMP/sample.rs" <<'RS'
pub struct Wrapper(String);
pub struct Marker;
pub struct Empty {}
pub struct Wire {
    #[serde(rename = "kind")]
    pub variant: String,
    pub plain_name: u8,
}
pub enum Choice {
    A,
    #[serde(rename = "bee")]
    B(u8),
}
pub const NAME: &str = "a-long-enough-value";

#[cfg(test)]
mod tests {
    pub struct InTest {
        pub x: u8,
    }
}
RS

# The engine's tests begin at the first `#[cfg(test)]`, by the repository's
# convention, so `shapes tests-last` stops there.
read_source="$(printf '%s\n' "$TMP/sample.rs" | shapes tests-last | awk -F'\t' '{ print $1 " " $2 " [" $4 "]" }')"

source_has() {
  if grep -qxF "$1" <<<"$read_source"; then ok "$2"; else bad "$2 (wanted: $1; read: $read_source)"; fi
}
source_has "struct Wrapper []" "a tuple struct is read, with no members"
source_has "struct Marker []" "a unit struct is read, with no members"
source_has "struct Empty []" "an empty braced struct is read, with no members"
source_has "struct Wire [variant=kind,plain_name]" "a serde rename is read as the member's wire name"
source_has "enum Choice [A,B=bee]" "variants are read, with a rename"
source_has 'const NAME ["a-long-enough-value"]' "a literal constant is read with its value"
if grep -q "InTest" <<<"$read_source"; then bad "a type after #[cfg(test)] was read"; else ok "a type after #[cfg(test)] is not read"; fi

# Core's tests are not by convention last: a public type can follow a gated
# `use`, and only the gated item is left out.
cat >"$TMP/gated.rs" <<'RS'
pub struct Before {
    pub a: u8,
}

#[cfg(test)]
use crate::test_support;

#[cfg(test)]
mod tests {
    pub struct InTest {
        pub x: u8,
    }
}

#[cfg(test)]
#[derive(Debug)]
struct Helper {
    y: u8,
}

pub struct After {
    pub b: u8,
}
RS

gated_core="$(printf '%s\n' "$TMP/gated.rs" | shapes | awk -F'\t' '{ print $2 }' | paste -sd, -)"
gated_engine="$(printf '%s\n' "$TMP/gated.rs" | shapes tests-last | awk -F'\t' '{ print $2 }' | paste -sd, -)"
if [[ "$gated_core" == "Before,After" ]]; then
  ok "in core, a type after a gated item is read and the gated items are not"
else
  bad "in core, a type after a gated item: wanted Before,After; read: $gated_core"
fi
if [[ "$gated_engine" == "Before" ]]; then
  ok "in the engine, nothing after the first #[cfg(test)] is read"
else
  bad "in the engine, wanted Before; read: $gated_engine"
fi

# A checkout, or a cargo home, may sit under a path with a space in it.
mkdir -p "$TMP/a dir"
printf 'pub struct Spaced {\n    pub x: u8,\n}\n' >"$TMP/a dir/spaced.rs"
if [[ "$(printf '%s\n' "$TMP/a dir/spaced.rs" | shapes tests-last | awk -F'\t' '{ print $2 }')" == "Spaced" ]]; then
  ok "a file under a path with a space is read"
else
  bad "a file under a path with a space was not read"
fi

# ── The record ───────────────────────────────────────────────────────────────

one="same-shape${T}0.75${T}struct${T}Mirror${T}e.rs:1${T}dpp-domain${T}Foo${T}3${T}${T}"
printf '%s\n' "$one" >"$TMP/one.tsv"

verdict() {
  if compare_shadows "$TMP/one.tsv" "$1" 2>"$TMP/stderr"; then echo accept; else echo reject; fi
}

printf '# a comment\n\n' >"$TMP/empty.allow"
if [[ "$(verdict "$TMP/empty.allow")" == reject ]] && grep -q '^NEW:' "$TMP/stderr"; then
  ok "a shadow nobody recorded is refused, and called new"
else
  bad "an unrecorded shadow was accepted"
fi

printf 'same-shape\tMirror\tdpp-domain::Foo\tan adapter, on purpose\n' >"$TMP/recorded.allow"
if [[ "$(verdict "$TMP/recorded.allow")" == accept ]]; then
  ok "a recorded shadow is accepted"
else
  bad "a recorded shadow was refused"
fi

printf 'same-shape\tMirror\tdpp-domain::Foo\tan adapter\nsame-name\tGone\tdpp-domain::Gone\tfixed since\n' >"$TMP/stale.allow"
if [[ "$(verdict "$TMP/stale.allow")" == reject ]] && grep -q '^STALE:' "$TMP/stderr"; then
  ok "a record of a shadow that is gone is refused, so the list only shrinks"
else
  bad "a stale record was accepted"
fi

printf 'same-shape\tMirror\tdpp-domain::Foo\t\n' >"$TMP/noreason.allow"
if [[ "$(verdict "$TMP/noreason.allow")" == reject ]] && grep -q '^NO REASON:' "$TMP/stderr"; then
  ok "a record with no reason is refused"
else
  bad "a record with no reason was accepted"
fi

# With nothing found, a record that cannot be read must not pass for an empty one.
: >"$TMP/none.tsv"
if compare_shadows "$TMP/none.tsv" "$TMP/no-such.allow" 2>"$TMP/stderr"; then
  bad "an unreadable record was accepted"
elif grep -q '^UNREADABLE:' "$TMP/stderr"; then
  ok "a record that cannot be read is refused, even with nothing found"
else
  bad "an unreadable record was refused for another reason"
fi
if compare_shadows "$TMP/none.tsv" "$TMP/empty.allow" 2>/dev/null; then
  ok "a comment-only record passes when nothing is found"
else
  bad "a comment-only record was refused"
fi

echo "core-api self-test: $pass passed, $fail failed."
[[ "$fail" -eq 0 ]]
