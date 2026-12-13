#!/usr/bin/env bash
# Test key stores must not use a passphrase literal in source.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

shopt -s globstar nullglob
files=("$ROOT"/crates/**/*.rs "$ROOT"/cli/**/*.rs)
if ((${#files[@]} == 0)); then
    printf '%s\n' 'ERROR: no workspace Rust sources found; passphrases were not checked' >&2
    exit 2
fi

awk '
function newline_count(text, start, end, i, count) {
    count = 0
    for (i = start; i <= end; i++) {
        if (substr(text, i, 1) == "\n") count++
    }
    return count
}

function rust_string_end(text, start, size, raw, prefix, quote, hashes, closing, close_size, i, c) {
    raw = 0
    prefix = 0
    if (substr(text, start, 2) == "br" || substr(text, start, 2) == "cr") {
        raw = 1
        prefix = 2
    } else if (substr(text, start, 1) == "r") {
        raw = 1
        prefix = 1
    } else if ((substr(text, start, 1) == "b" || substr(text, start, 1) == "c") && substr(text, start + 1, 1) == "\"") {
        prefix = 1
    } else if (substr(text, start, 1) != "\"") {
        return 0
    }

    quote = start + prefix
    if (raw) {
        hashes = 0
        while (substr(text, quote, 1) == "#") {
            hashes++
            quote++
        }
        if (substr(text, quote, 1) != "\"") return 0
        closing = "\""
        for (i = 0; i < hashes; i++) closing = closing "#"
        close_size = length(closing)
        for (i = quote + 1; i <= size; i++) {
            if (substr(text, i, close_size) == closing) return i + close_size - 1
        }
        return size
    }

    if (substr(text, quote, 1) != "\"") return 0
    for (i = quote + 1; i <= size; i++) {
        c = substr(text, i, 1)
        if (c == "\\") {
            i++
        } else if (c == "\"") {
            return i
        }
    }
    return size
}

function rust_char_end(text, start, size, i, c, digits) {
    i = start + 1
    if (i > size) return 0
    c = substr(text, i, 1)
    if (c == "\n" || c == "\r" || c == "\047") return 0
    if (c == "\\") {
        i++
        if (i > size || substr(text, i, 1) == "\n") return 0
        c = substr(text, i, 1)
        if (c == "u" && substr(text, i + 1, 1) == "{") {
            i += 2
            digits = 0
            while (i <= size && substr(text, i, 1) != "}") {
                c = substr(text, i, 1)
                if (c != "_" && c !~ /[[:xdigit:]]/) return 0
                if (c != "_") digits++
                if (digits > 6) return 0
                i++
            }
            if (i > size) return 0
            if (digits == 0) return 0
        } else if (c == "x") {
            if (substr(text, i + 1, 1) !~ /^[[:xdigit:]]$/ ||
                substr(text, i + 2, 1) !~ /^[[:xdigit:]]$/) return 0
            i += 2
        } else if (c != "n" && c != "r" && c != "t" && c != "\\" &&
                   c != "0" && c != "\047" && c != "\"") {
            return 0
        }
    }
    if (substr(text, i + 1, 1) == "\047") return i + 1
    return 0
}

function tokenize(text, size, i, j, start, end, c, pair, line, depth, kind, value, top) {
    for (top in token_kind) delete token_kind[top]
    for (top in token_value) delete token_value[top]
    for (top in token_line) delete token_line[top]
    token_count = 0
    size = length(text)
    i = 1
    line = 1

    while (i <= size) {
        c = substr(text, i, 1)
        pair = substr(text, i, 2)
        if (c ~ /[[:space:]]/) {
            if (c == "\n") line++
            i++
            continue
        }
        if (pair == "//") {
            while (i <= size && substr(text, i, 1) != "\n") i++
            continue
        }
        if (pair == "/*") {
            start = i
            depth = 1
            i += 2
            while (i <= size && depth > 0) {
                pair = substr(text, i, 2)
                if (pair == "/*") {
                    depth++
                    i += 2
                } else if (pair == "*/") {
                    depth--
                    i += 2
                } else {
                    i++
                }
            }
            line += newline_count(text, start, i - 1)
            continue
        }

        end = rust_string_end(text, i, size)
        if (end > 0) {
            token_count++
            token_kind[token_count] = "string"
            token_value[token_count] = substr(text, i, end - i + 1)
            token_line[token_count] = line
            line += newline_count(text, i, end)
            i = end + 1
            continue
        }

        if (c == "\047") {
            end = rust_char_end(text, i, size)
            if (end > 0) {
                line += newline_count(text, i, end)
                i = end + 1
                continue
            }
        }

        if (c ~ /[[:alpha:]_]/) {
            start = i
            i++
            while (i <= size && substr(text, i, 1) ~ /[[:alnum:]_]/) i++
            token_count++
            token_kind[token_count] = "ident"
            token_value[token_count] = substr(text, start, i - start)
            token_line[token_count] = line
            continue
        }

        token_count++
        token_kind[token_count] = "punct"
        token_value[token_count] = pair == "::" ? "::" : c
        token_line[token_count] = line
        i += pair == "::" ? 2 : 1
    }
}

function literal_expression(start, end, i, depth) {
    while (start <= end && token_kind[start] == "punct" && token_value[start] == "&") start++
    if (start > end) return 0

    if (token_kind[start] == "punct" && token_value[start] == "(") {
        depth = 0
        for (i = start; i <= end; i++) {
            if (token_kind[i] != "punct") continue
            if (token_value[i] == "(") depth++
            else if (token_value[i] == ")") {
                depth--
                if (depth == 0) {
                    if (i == end) return literal_expression(start + 1, end - 1)
                    break
                }
            }
        }
    }

    return token_kind[start] == "string"
}

function literal_passphrase_calls(path, text, report, i, j, depth, argument, literal, closed, value, expected, count, generic_depth, second_start) {
    tokenize(text)
    count = 0
    for (i = 1; i <= token_count - 3; i++) {
        if (token_kind[i] != "ident" || token_value[i] != "KeyStore" ||
            token_kind[i + 1] != "punct" || token_value[i + 1] != "::" ||
            token_kind[i + 2] != "ident" ||
            (token_value[i + 2] != "create" && token_value[i + 2] != "open" && token_value[i + 2] != "open_and_migrate") ||
            token_kind[i + 3] != "punct" || token_value[i + 3] != "(") continue

        depth = 0
        argument = 1
        literal = 0
        closed = 0
        generic_depth = 0
        second_start = 0
        for (j = i + 4; j <= token_count; j++) {
            value = token_value[j]
            if (token_kind[j] == "punct" && value == "<" &&
                (generic_depth > 0 || (j > i + 4 && token_kind[j - 1] == "punct" && token_value[j - 1] == "::"))) {
                generic_depth++
                continue
            }
            if (token_kind[j] == "punct" && value == ">" && generic_depth > 0 &&
                !(j > i + 4 && token_kind[j - 1] == "punct" && token_value[j - 1] == "-")) {
                generic_depth--
                continue
            }
            if (token_kind[j] == "punct" && (value == "(" || value == "[" || value == "{")) {
                depth++
                nesting[depth] = value
                continue
            }
            if (token_kind[j] == "punct" && (value == ")" || value == "]" || value == "}")) {
                if (depth == 0) {
                    if (value == ")") closed = 1
                    break
                }
                expected = value == ")" ? "(" : (value == "]" ? "[" : "{")
                if (nesting[depth] == expected) depth--
                continue
            }
            if (token_kind[j] == "punct" && value == "," && depth == 0 && generic_depth == 0) {
                if (argument == 1) second_start = j + 1
                argument++
                continue
            }
        }

        if (closed && second_start > 0) literal = literal_expression(second_start, j - 1)
        if (closed && argument > 1 && literal) {
            count++
            if (report) printf "%s:%d: KeyStore::%s uses a string literal in its passphrase argument\n", path, token_line[i], token_value[i + 2] > "/dev/stderr"
        }
    }
    return count
}

function self_test() {
    if (literal_passphrase_calls("self-test", "KeyStore::create(\n path.join(\"store\"),\n \"literal\",\n);", 0) != 1) return 0
    if (literal_passphrase_calls("self-test", "KeyStore::open(path, r#\"literal\"#);", 0) != 1) return 0
    if (literal_passphrase_calls("self-test", "let store: &\047_ _ = &KeyStore::open(path, \"fixture\047s-passphrase\");", 0) != 1) return 0
    if (literal_passphrase_calls("self-test", "let marker = \047x\047; KeyStore::open(path, \"literal\");", 0) != 1) return 0
    if (literal_passphrase_calls("self-test", "KeyStore::open(test_path::<u8, u16>(), \"literal\");", 0) != 1) return 0
    if (literal_passphrase_calls("self-test", "KeyStore::open(test_path(), \"literal\");", 0) != 1) return 0
    if (literal_passphrase_calls("self-test", "KeyStore::create(dir.join(\"store\"), &passphrase);", 0) != 0) return 0
    if (literal_passphrase_calls("self-test", "KeyStore::open(path, &std::env::var(\"KEY_STORE_PASSPHRASE\")?);", 0) != 0) return 0
    if (literal_passphrase_calls("self-test", "// KeyStore::create(path, \"example\");\nlet note = \"not a call\";", 0) != 0) return 0
    return 1
}

BEGIN {
    if (!self_test()) {
        print "SELF-TEST FAILED: literal passphrase detection is incorrect" > "/dev/stderr"
        self_test_failed = 1
        exit 2
    }
}

FNR == 1 {
    if (current_file != "") violations += literal_passphrase_calls(current_file, source, 1)
    current_file = FILENAME
    source = ""
}

{
    source = source $0 "\n"
}

END {
    if (self_test_failed) exit 2
    if (current_file != "") violations += literal_passphrase_calls(current_file, source, 1)
    if (violations > 0) {
        print "ERROR: use a passphrase derived from a temporary directory name" > "/dev/stderr"
        exit 1
    }
    print "no-hardcoded-keystore-passphrases: no key-store passphrase literals."
}
' "${files[@]}"