#!/usr/bin/env bash
# Runs `certval cms` against messages openssl made and the script then broke, under every --crypto
# choice the certval binary offers, and reports a matrix of what each choice did with each case.
# Every case is expected to be refused, and for a stated reason.
#
#   decrypt  openssl encrypts, one field of the message is changed, certval decrypts:
#            RSA PKCS #1 v1.5 and OAEP encryptedKey; ECDH originator key, KDF, key wrap and
#            encryptedKey; ML-KEM ciphertext, KDF, kekLength and encryptedKey; the content
#            algorithm's key size; AES-CBC padding; AES-GCM tag, nonce, ciphertext and tag length;
#            and the recipient's certificate presented with another key
#   verify   openssl signs, one field of the message is changed, certval verifies and validates
#            against the test CA: the signature (RSA PKCS #1 v1.5 and PSS, ECDSA, ML-DSA), the
#            content with and without signed attributes, the messageDigest, signingTime and
#            content-type attributes, a digestAlgorithm the signature algorithm does not use,
#            detached content, and signers whose certificates do not lead to the test CA
#   ts       openssl requests a timestamp and answers it as the authority, one field of the
#            response is changed, certval ts verify checks it as the answer to the request: the
#            status, the token's signature, the TSTInfo's imprint, nonce, genTime, policy and
#            serial number, the ESSCertIDv2 attribute, the eContentType, and an authority whose
#            certificate does not lead to the test CA
#   pkcs12   openssl writes a PKCS #12 file, one field of it is changed, certval pkcs12 inspect
#            opens it: the MAC, its salt and its iteration count, and a field the MAC covers; and,
#            in a file written without a MAC so that the change reaches the decryption, the
#            ciphertext, salt, IV and iteration count of the encrypted safe and of the shrouded
#            key. Without a MAC nothing authenticates the file: those cases show that a
#            decryption that fails, or leaves something other than a PKCS #8 key, is reported,
#            not that every change is caught. pkcs12 takes no --crypto, since certval-pkcs12
#            performs its own password-based encryption and MAC: its cells are software's, every
#            other choice's are n/a, and it is left out when software is not among the choices
#
# A test CA and keys are made with openssl in WORKDIR, as scripts/openssl-interop.sh makes them.
# ML-DSA needs openssl 3.5, and ML-KEM in CMS 3.6; with an older openssl those cases are left
# out and the summary says so.
#
# On Windows the script runs under Git for Windows' bash, with a certval.exe built there (the
# openssl choice is not offered on Windows). Git's own openssl is 3.1, which leaves ML-DSA and
# ML-KEM out; -s names a newer one, such as the OpenSSL winget installs.
#
# Each field is found with `openssl asn1parse` and changed in place, one octet, so that the
# message still decodes and the change reaches the check the case is about rather than the
# decoder. Each case runs first unbroken, as a control: a control certval does not pass proves
# nothing about the broken message. The broken message then runs with --only, so that the choice
# alone handles it, and again without --only when the choice declines:
#
#   ok        the choice refused it, for the reason the case expects
#   sw        the choice declined, and software behind it refused it for that reason
#   no        the choice declined, and software could not stand in either
#   n/a       the choice has no key for it (PKCS #11 holds only the keys pkcs11-tool can import)
#   ACCEPTED  certval succeeded with the broken message
#   REASON    certval refused it, but not for the reason the case expects
#   DECODE    certval refused it as undecodable: the change broke the encoding, not the field
#   CTRL      certval did not pass the unbroken message, so the case says nothing
#   NOFIELD   the field the case changes was not found in openssl's message
#   OSSL      openssl could not make the input for the case (the row is openssl's limit)
#
# A certval built with --no-default-features --features awslc-fips runs --crypto aws-lc on
# AWS-LC's FIPS module, which on macOS and Windows is a shared library that cargo leaves under its
# build directory, so a certval built with cargo does not start on its own. Then, as in
# openssl-interop.sh, the script finds the library under build/aws-lc-fips-sys-*/out/build/artifacts
# beside the binary (or in --fips-lib-dir) and runs certval, and only certval, with that directory
# on DYLD_LIBRARY_PATH (macOS) or PATH (Windows).
#
# Usage:
#   scripts/openssl-tamper.sh [-c CERTVAL] [-s OPENSSL] [-w WORKDIR] [--crypto LIST]
#                             [--ops decrypt,verify,ts,pkcs12]
#                             [--pkcs11-module FILE] [--pkcs11-token LABEL] [--pkcs11-pin PIN]
#                             [--log FILE] [--archive] [--fips-lib-dir DIR]
#
#   -c CERTVAL        the certval binary, built with the openssl feature to include that choice;
#                     defaults to $CERTVAL, then certval on PATH
#   -s OPENSSL        the openssl binary; defaults to $OPENSSL, then openssl on PATH
#   -w WORKDIR        where the keys, messages and results go; defaults to a new directory under
#                     $TMPDIR
#   --crypto LIST     the --crypto choices to run; defaults to every one the binary offers, without
#                     pkcs11 when no module is named
#   --ops LIST        run only these operations; ts is left out of the default when the certval
#                     binary has no `ts` command, and pkcs12 when it has no `pkcs12` command
#   --pkcs11-module, --pkcs11-token, --pkcs11-pin
#                     the module, token label and user PIN for pkcs11; default to
#                     $CERTVAL_PKCS11_MODULE, $CERTVAL_PKCS11_TOKEN_LABEL and
#                     $CERTVAL_PKCS11_USER_PIN, as certval-pkcs11's env script sets them
#   --log FILE        writes every openssl, certval and pkcs11-tool command the script runs to FILE,
#                     under a comment line for each case, ready to paste into a shell (the PIN
#                     included); the octet changes are logged as comments
#   --archive         keeps each case's messages in WORKDIR/archive/OP/CASE: control.der, the
#                     message openssl made; broken.der, the message certval refused; and
#                     change.txt, what was changed, with `cmp -l` of the two. The cases that
#                     change no octet keep the files they vary instead
#   --fips-lib-dir DIR
#                     the directory holding AWS-LC's FIPS module (libaws_lc_fips_*_crypto.dylib on
#                     macOS, aws_lc_fips_*_crypto.dll on Windows), for a certval that does not
#                     start on its own; by default it is looked for beside the binary as above
#
# For pkcs11, the RSA, EC and ML-KEM keys are put on the token as token objects with an ID of this
# run's own, and removed when the script exits: with pkcs11-tool (OpenSC), except ML-KEM keys, which
# go on with SoftHSM's softhsm2-util, keeping the seed that pkcs11-tool drops and SoftHSM needs to
# decapsulate (see softhsm_util). Decrypting takes the key
# by the message's recipient identifiers, as `certval cms decrypt` does without --key.
#
# Exit status: 0 when every cell is ok, sw, no or n/a; 1 when any is ACCEPTED, REASON, DECODE,
# CTRL, NOFIELD or OSSL; 2 on a usage error. Every non-ok cell's commands and messages are in
# WORKDIR/report.txt, the matrix in WORKDIR/summary.txt, one line per cell in WORKDIR/results.tsv,
# and the message of every refusal in WORKDIR/reasons.tsv.

set -euo pipefail

CERTVAL=${CERTVAL:-certval}
OPENSSL=${OPENSSL:-openssl}
WORK=
CRYPTOS=
OPS=
PKCS11_MODULE=${CERTVAL_PKCS11_MODULE:-}
PKCS11_TOKEN=${CERTVAL_PKCS11_TOKEN_LABEL:-}
PKCS11_PIN=${CERTVAL_PKCS11_USER_PIN:-}
LOG=
ARCHIVE=0
FIPS_LIB_DIR=

usage() {
    sed -n '/^# Usage:/,/^# For pkcs11/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case $1 in
        -c) CERTVAL=$2; shift 2 ;;
        -s) OPENSSL=$2; shift 2 ;;
        -w) WORK=$2; shift 2 ;;
        --crypto) CRYPTOS=$2; shift 2 ;;
        --ops) OPS=$2; shift 2 ;;
        --pkcs11-module) PKCS11_MODULE=$2; shift 2 ;;
        --pkcs11-token) PKCS11_TOKEN=$2; shift 2 ;;
        --pkcs11-pin) PKCS11_PIN=$2; shift 2 ;;
        --log) LOG=$2; shift 2 ;;
        --archive) ARCHIVE=1; shift ;;
        --fips-lib-dir) FIPS_LIB_DIR=$2; shift 2 ;;
        -h|--help) usage ;;
        *) echo "unknown argument: $1" >&2; usage ;;
    esac
done

for op in $(printf '%s\n' "$OPS" | tr ',' ' '); do
    case $op in decrypt|verify|ts|pkcs12) ;; *) echo "unknown operation: $op" >&2; usage ;; esac
done

command -v "$CERTVAL" >/dev/null || { echo "certval not found: $CERTVAL" >&2; exit 2; }
command -v "$OPENSSL" >/dev/null || { echo "openssl not found: $OPENSSL" >&2; exit 2; }
# Absolute, since certval and openssl run from inside WORKDIR.
absolute() { local p; p=$(command -v "$1"); case $p in /*) echo "$p" ;; *) echo "$(cd "$(dirname "$p")" && pwd)/$(basename "$p")" ;; esac; }
CERTVAL=$(absolute "$CERTVAL")
OPENSSL=$(absolute "$OPENSSL")

# A FIPS build whose AWS-LC module is a shared library cargo left in its build directory (see the
# top of this file): when certval does not start on its own, or --fips-lib-dir is given, find the
# library and run certval with its directory on the loader's path. LOADER_ENV holds that one
# NAME=VALUE for env, so openssl never sees it. The first try is a { } group with its stderr
# redirected: a certval that cannot load the library aborts, and bash reports that on its own
# stderr, which the group's redirection covers (a subshell does not: bash runs its last command
# without forking again, so the outer shell still reports it).
LOADER_ENV=()
if [ -n "$FIPS_LIB_DIR" ] || ! { "$CERTVAL" list-crypto; } >/dev/null 2>&1; then
    case $(uname -s) in
        Darwin) loader_var=DYLD_LIBRARY_PATH; fips_lib='libaws_lc_fips_*_crypto.dylib' ;;
        MINGW*|MSYS*) loader_var=PATH; fips_lib='aws_lc_fips_*_crypto.dll' ;;
        *) echo "$CERTVAL does not run" >&2; exit 2 ;;
    esac
    if [ -z "$FIPS_LIB_DIR" ]; then
        # The newest, should several builds of aws-lc-fips-sys sit side by side.
        lib=$(ls -t "$(dirname "$CERTVAL")"/build/aws-lc-fips-sys-*/out/build/artifacts/$fips_lib 2>/dev/null | head -1 || true)
        [ -n "$lib" ] || { echo "$CERTVAL does not run, and there is no $fips_lib under $(dirname "$CERTVAL")/build to run it with; name its directory with --fips-lib-dir" >&2; exit 2; }
        FIPS_LIB_DIR=$(dirname "$lib")
    fi
    FIPS_LIB_DIR=$(cd "$FIPS_LIB_DIR" && pwd)
    if [ "$loader_var" = PATH ]; then
        LOADER_ENV=("PATH=$FIPS_LIB_DIR:$PATH")
    else
        LOADER_ENV=("$loader_var=$FIPS_LIB_DIR")
    fi
fi
# certval ARGS...: the certval binary, with LOADER_ENV when there is one.
certval() { env ${LOADER_ENV[@]+"${LOADER_ENV[@]}"} "$CERTVAL" "$@"; }
certval list-crypto >/dev/null 2>&1 || { echo "$CERTVAL does not run${FIPS_LIB_DIR:+ with $FIPS_LIB_DIR on the loader path}" >&2; exit 2; }
# The aws-lc line of the listing, which says "(FIPS module)" in a FIPS build.
AWSLC_LINE=$(certval list-crypto | awk '$1 == "aws-lc"' || true)
[ -n "$WORK" ] || WORK=$(mktemp -d "${TMPDIR:-/tmp}/certval-openssl-tamper.XXXXXX")
mkdir -p "$WORK"
WORK=$(cd "$WORK" && pwd)
PKI=$WORK/pki
mkdir -p "$PKI"
REPORT=$WORK/report.txt
RESULTS=$WORK/results.tsv
REASONS=$WORK/reasons.tsv
: > "$REPORT"
: > "$RESULTS"
: > "$REASONS"
if [ -n "$LOG" ]; then
    : > "$LOG"
    LOG=$(cd "$(dirname "$LOG")" && pwd)/$(basename "$LOG")
fi

# logcmd COMMAND...: appends COMMAND to the --log file, quoted for a shell.
logcmd() {
    [ -n "$LOG" ] || return 0
    { printf '%q' "$1"; shift; [ $# -eq 0 ] || printf ' %q' "$@"; printf '\n'; } >> "$LOG"
}
# logcase TEXT: a comment line in the --log file ahead of a case's commands.
logcase() {
    [ -n "$LOG" ] || return 0
    printf '\n# %s\n' "$*" >> "$LOG"
}
# lognote TEXT: a comment line in the --log file among a case's commands.
lognote() {
    [ -n "$LOG" ] || return 0
    printf '# %s\n' "$*" >> "$LOG"
}

# The choices the binary offers, from its short help: "[possible values: software, openssl, ...]".
help=$(certval cms decrypt -h)
offered=$(printf '%s\n' "$help" | awk '/--crypto/ {c = 1} c && /possible values:/ {sub(/.*possible values: /, ""); sub(/\].*/, ""); gsub(/ /, ""); print; exit}')
[ -n "$offered" ] || { echo "could not read the --crypto choices from certval cms decrypt -h" >&2; exit 2; }
if [ -z "$CRYPTOS" ]; then
    CRYPTOS=$offered
    [ -n "$PKCS11_MODULE" ] || CRYPTOS=$(printf '%s\n' "$CRYPTOS" | tr ',' '\n' | grep -vx pkcs11 | paste -sd, -)
fi
for c in $(printf '%s\n' "$CRYPTOS" | tr ',' ' '); do
    case ",$offered," in *",$c,"*) ;; *) echo "$CERTVAL does not offer --crypto $c (it offers $offered)" >&2; exit 2 ;; esac
done
BACKENDS=$(printf '%s\n' "$CRYPTOS" | tr ',' ' ')

HAS_TS=0
certval ts verify -h >/dev/null 2>&1 && HAS_TS=1
HAS_P12=0
certval pkcs12 inspect -h >/dev/null 2>&1 && HAS_P12=1
if [ -z "$OPS" ]; then
    OPS=decrypt,verify
    if [ "$HAS_TS" = 1 ]; then OPS=$OPS,ts; else echo "certval has no ts command: ts left out"; fi
    if [ "$HAS_P12" = 1 ]; then OPS=$OPS,pkcs12; else echo "certval has no pkcs12 command: pkcs12 left out"; fi
fi
case ",$OPS," in
    *,ts,*) [ "$HAS_TS" = 1 ] || { echo "$CERTVAL has no ts command" >&2; exit 2; } ;;
esac
case ",$OPS," in
    *,pkcs12,*) [ "$HAS_P12" = 1 ] || { echo "$CERTVAL has no pkcs12 command" >&2; exit 2; } ;;
esac

wanted() { case ",$OPS," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }

# contains TEXT PATTERN: whether TEXT holds PATTERN, matched in the shell (see openssl-interop.sh
# for why not `printf | grep -q` under pipefail).
contains() { case $1 in *"$2"*) return 0 ;; *) return 1 ;; esac; }

# ---- openssl's version decides the post-quantum cases

version=$("$OPENSSL" version | awk '{print $2}')
major=${version%%.*}
minor=${version#*.}; minor=${minor%%.*}
PQ_SIG=0; PQ_KEM=0
if [ "$major" -gt 3 ] || { [ "$major" = 3 ] && [ "$minor" -ge 5 ]; }; then PQ_SIG=1; fi
if [ "$major" -gt 3 ] || { [ "$major" = 3 ] && [ "$minor" -ge 6 ]; }; then PQ_KEM=1; fi

# Under Git for Windows' bash, certval and openssl are native programs: the shell converts the
# POSIX paths among their arguments to Windows paths, which keeps WORKDIR usable as it is, but
# would make a path of -subj's /CN=... too, so that is excluded; and a path in an environment
# variable is not converted, so OPENSSL_CONF is given a Windows one.
windows_path() { printf '%s\n' "$1"; }
case $(uname -s) in
    MINGW*|MSYS*) export MSYS2_ARG_CONV_EXCL='/CN='; windows_path() { cygpath -m "$1"; } ;;
esac
export OPENSSL_CONF
OPENSSL_CONF=$(windows_path "$PKI/openssl.cnf")
printf '[req]\ndistinguished_name = dn\n[dn]\n' > "$OPENSSL_CONF"
if [ -n "$LOG" ]; then
    logcmd cd "$PKI"
    logcmd export "OPENSSL_CONF=$OPENSSL_CONF"
    logcase "the test PKI"
fi

ossl() { logcmd "$OPENSSL" "$@"; (cd "$PKI" && "$OPENSSL" "$@"); }

# ---- the test PKI

MSG=$PKI/message.txt
printf 'certval openssl-tamper, a message longer than one AES block so that padding is exercised\n' > "$MSG"

echo "making the test PKI in $PKI"
ca_ext="-addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign,cRLSign"
# shellcheck disable=SC2086
ossl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt \
    -subj "/CN=certval openssl-tamper CA" -days 2 $ca_ext 2>/dev/null
# Two CAs the anchor does not lead to: one with the test CA's name and a key of its own, and one
# with a name of its own.
# shellcheck disable=SC2086
ossl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout same-name.key -out same-name.crt \
    -subj "/CN=certval openssl-tamper CA" -days 2 $ca_ext 2>/dev/null
# shellcheck disable=SC2086
ossl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout other.key -out other.crt \
    -subj "/CN=another CA" -days 2 $ca_ext 2>/dev/null
printf 'basicConstraints=CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$PKI/ee.ext"

RSA_KEYS="rsa2048"
EC_KEYS="p256 p384"
KEM_KEYS=""
DSA_KEYS=""
[ "$PQ_KEM" = 1 ] && KEM_KEYS="mlkem768"
[ "$PQ_SIG" = 1 ] && DSA_KEYS="mldsa65"

genkey() {
    case $1 in
        rsa2048) ossl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1.key" ;;
        p256) ossl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key" ;;
        p384) ossl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$1.key" ;;
        mlkem768) ossl genpkey -algorithm ML-KEM-768 -out "$1.key" ;;
        mldsa65) ossl genpkey -algorithm ML-DSA-65 -out "$1.key" ;;
    esac
}

for k in $RSA_KEYS $EC_KEYS $KEM_KEYS $DSA_KEYS; do
    genkey "$k" 2>/dev/null
    issue="-CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile ee.ext -out $k.crt"
    case $k in
        mlkem*)
            # An ML-KEM key cannot sign a request, so its certificate is made from the public key.
            ossl pkey -in "$k.key" -pubout -out "$k.pub"
            # shellcheck disable=SC2086
            ossl x509 -new -subj "/CN=$k" -force_pubkey "$k.pub" $issue 2>/dev/null ;;
        *)
            ossl req -new -key "$k.key" -subj "/CN=$k" -out "$k.csr"
            # shellcheck disable=SC2086
            ossl x509 -req -in "$k.csr" $issue 2>/dev/null ;;
    esac
done
# A key of rsa2048's kind that is not rsa2048's.
ossl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out other-rsa2048.key 2>/dev/null
for ca in same-name other; do
    ossl x509 -req -in p256.csr -CA "$ca.crt" -CAkey "$ca.key" -CAcreateserial -days 2 \
        -extfile ee.ext -out "p256-from-$ca.crt" 2>/dev/null
done

# ---- keys on a PKCS #11 token

ON_TOKEN=" "
TOKEN_IDS=""
P11_ARGS=()
p11tool() {
    local token=()
    [ -z "$PKCS11_TOKEN" ] || token=(--token-label "$PKCS11_TOKEN")
    logcmd pkcs11-tool --module "$PKCS11_MODULE" ${token[@]+"${token[@]}"} --login --pin "$PKCS11_PIN" "$@"
    pkcs11-tool --module "$PKCS11_MODULE" ${token[@]+"${token[@]}"} --login --pin "$PKCS11_PIN" "$@"
}
# The softhsm2-util of the SoftHSM build behind --pkcs11-module (SOFTHSM2_UTIL overrides), or
# nothing for another module. pkcs11-tool (OpenSC 0.27) drops an ML-KEM key's seed when it writes a
# PKCS #8 key, and SoftHSM decapsulates only with the seed (CKA_SEED), so ML-KEM keys go on with
# softhsm2-util --import, which keeps it. It has to be the module's own build: an older
# softhsm2-util on PATH may have no ML-KEM.
softhsm_util() {
    if [ -n "${SOFTHSM2_UTIL:-}" ]; then
        echo "$SOFTHSM2_UTIL"
        return
    fi
    case $(basename "$PKCS11_MODULE") in
        libsofthsm2.*)
            local util
            util=$(cd "$(dirname "$PKCS11_MODULE")/../.." 2>/dev/null && pwd)/bin/softhsm2-util
            [ -x "$util" ] && echo "$util" ;;
    esac
}

# Puts key K's private key (PKCS #8 in $PKI/K.key and $PKI/K.p8) on the token with ID and LABEL,
# and any further arguments as pkcs11-tool usage flags.
put_private_key() {
    local k=$1 id=$2 label=$3 util
    shift 3
    case $k in
        mlkem*)
            util=$(softhsm_util)
            if [ -n "$util" ] && [ -n "$PKCS11_TOKEN" ]; then
                logcmd "$util" --import "$PKI/$k.key" --token "$PKCS11_TOKEN" --label "$label" \
                    --id "$id" --pin "$PKCS11_PIN" --no-public-key
                "$util" --import "$PKI/$k.key" --token "$PKCS11_TOKEN" --label "$label" \
                    --id "$id" --pin "$PKCS11_PIN" --no-public-key
                return
            fi ;;
    esac
    p11tool --write-object "$PKI/$k.p8" --type privkey --id "$id" --label "$label" "$@"
}
cleanup_token() {
    local id
    logcase "removing the keys from the token"
    for id in $TOKEN_IDS; do
        p11tool --delete-object --type privkey --id "$id" >/dev/null 2>&1 || true
        p11tool --delete-object --type cert --id "$id" >/dev/null 2>&1 || true
    done
}
case " $BACKENDS " in
    *" pkcs11 "*)
        [ -n "$PKCS11_PIN" ] || { echo "pkcs11 needs --pkcs11-pin (or CERTVAL_PKCS11_USER_PIN)" >&2; exit 2; }
        P11_ARGS=(--pkcs11-module "$PKCS11_MODULE" --pkcs11-pin "$PKCS11_PIN")
        [ -z "$PKCS11_TOKEN" ] || P11_ARGS+=(--pkcs11-token "$PKCS11_TOKEN")
        if command -v pkcs11-tool >/dev/null; then
            trap cleanup_token EXIT
            logcase "keys on the token"
            run_id=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
            n=0
            for k in $RSA_KEYS $EC_KEYS $KEM_KEYS; do
                n=$((n + 1))
                id=$run_id$(printf '%02x' "$n")
                ossl pkcs8 -topk8 -nocrypt -in "$k.key" -outform DER -out "$k.p8"
                ossl x509 -in "$k.crt" -outform DER -out "$k.der"
                if put_private_key "$k" "$id" "certval-tamper-$k" \
                        --usage-decrypt --usage-derive >/dev/null 2>&1; then
                    TOKEN_IDS="$TOKEN_IDS $id"
                    if p11tool --write-object "$PKI/$k.der" --type cert --id "$id" --label "certval-tamper-$k" >/dev/null 2>&1; then
                        ON_TOKEN="$ON_TOKEN$k "
                    fi
                fi
            done
            echo "keys on the token: ${ON_TOKEN# }"
        else
            echo "pkcs11-tool not found: pkcs11 decrypts with no key (n/a)"
        fi ;;
esac

# ---- finding and changing a field

# locate FILE WHICH PATTERN [AFTER]: finds, in openssl asn1parse's listing of FILE, the first,
# second or last (WHICH) line holding PATTERN, after the first line holding AFTER when one is given. Sets AT
# to the offset of its contents and LEN to their length; returns 1 when there is no such line.
locate() {
    local file=$1 which=$2 pattern=$3 after=${4:-} found
    found=$("$OPENSSL" asn1parse -inform DER -in "$file" | awk -v p="$pattern" -v a="$after" -v w="$which" '
        a != "" && !seen { if (index($0, a)) seen = 1; next }
        index($0, p) {
            split($0, f, ":"); o = f[1] + 0
            match($0, /hl= *[0-9]+/); h = substr($0, RSTART + 3, RLENGTH - 3) + 0
            match($0, / l= *[0-9]+/); l = substr($0, RSTART + 3, RLENGTH - 3) + 0
            r = (o + h) " " l
            n++
            if (w == "first" || (w == "second" && n == 2)) { print r; exit }
        }
        END { if (w == "last" && r != "") print r }')
    [ -n "$found" ] || return 1
    # shellcheck disable=SC2034 # AT and LEN are read by the POSITION expression mutate evaluates
    read -r AT LEN <<< "$found"
}

octet() { od -An -tx1 -j "$2" -N1 "$1" | tr -d ' \n'; }
poke() { printf "\\x$3" | dd of="$1" bs=1 seek="$2" count=1 conv=notrunc 2>/dev/null; }

# mutate FILE MODE WHICH PATTERN AFTER POSITION [VALUE]: locates the field (see locate) and, at
# POSITION, an arithmetic expression in AT and LEN, flips the low bit of the octet (MODE flip) or
# writes VALUE, two hex digits, in its place (MODE set). Returns 1 when the field is not found.
mutate() {
    local file=$1 mode=$2 which=$3 pattern=$4 after=$5 position=$6 value=${7:-} at old
    locate "$file" "$which" "$pattern" "$after" || return 1
    at=$((position))
    old=$(octet "$file" "$at")
    case $mode in
        flip) value=$(printf '%02x' $((0x$old ^ 1))) ;;
        set) ;;
    esac
    poke "$file" "$at" "$value"
    CHANGE="octet $at ($which \"$pattern\"${after:+ after \"$after\"}): $old -> $value"
    lognote "$CHANGE"
}

# archive TEXT FILE...: with --archive, copies each FILE (a path, or NAME=PATH to save it as
# NAME) to the case's directory under WORKDIR/archive, and writes TEXT to its change.txt, with
# `cmp -l` of control.der and broken.der when both are among the files.
archive() {
    [ "$ARCHIVE" = 1 ] || return 0
    local text=$1 dir f
    shift
    dir=$WORK/archive/$OP/$(printf '%s' "$CASE" | tr -cs 'A-Za-z0-9' '-' | sed 's/-$//')
    mkdir -p "$dir"
    for f in "$@"; do
        case $f in
            *=*) cp "${f#*=}" "$dir/${f%%=*}" ;;
            *) cp "$f" "$dir/" ;;
        esac
    done
    {
        printf '%s\n%s\n' "$OP  $CASE" "$text"
        if [ -f "$dir/control.der" ] && [ -f "$dir/broken.der" ]; then
            printf '\ncmp -l control.der broken.der (offset from 1, octets in octal):\n'
            cmp -l "$dir/control.der" "$dir/broken.der" || true
        fi
    } > "$dir/change.txt"
}

# ---- running certval and recording what happened

CV_OUT=$WORK/certval.out
CV_ERR=$WORK/certval.err
CONTENT=$WORK/content.out

cv() {
    local status=0
    logcmd ${LOADER_ENV[@]+env "${LOADER_ENV[@]}"} "$CERTVAL" "$@"
    (cd "$PKI" && certval "$@") > "$CV_OUT" 2> "$CV_ERR" || status=$?
    LAST_CMD="certval $*"
    return $status
}

record() {
    printf '%s\t%s\t%s\t%s\n' "$OP" "$CASE" "$1" "$2" >> "$RESULTS"
}

# note BACKEND OUTCOME TEXT: a non-ok cell, with what explains it, in the report.
note() {
    {
        printf '%s  %s  %s  %s\n' "$OP" "$CASE" "$1" "$2"
        printf '%s\n' "$3" | sed 's/^/    /'
    } >> "$REPORT"
}

# The openssl side of a case could not be made, or its field not found: every backend's cell
# says so.
every_cell() {
    local b
    for b in $BACKENDS; do record "$b" "$1"; done
    note "-" "$1" "$2"
}

DECLINED='not performed by this implementation'
UNDECODABLE='not a CMS message'
# ts reports a timestamp it cannot decode in these words.
UNDECODABLE_TS='not a timestamp token'

# cv_said: what certval said about the last run: stderr, or stdout when stderr is empty, as for
# ts verify, which reports a timestamp that did not verify on stdout.
cv_said() { if [ -s "$CV_ERR" ]; then cat "$CV_ERR"; else cat "$CV_OUT"; fi; }

# run_both BACKEND ARGS...: runs certval ARGS with --crypto BACKEND and --only, and again without
# --only when the choice declines. Sets RAN to only, all or declined (both declined), and
# returns certval's status from the last run.
run_both() {
    local b=$1
    shift
    local cargs=(--crypto "$b")
    [ "$b" != pkcs11 ] || cargs+=("${P11_ARGS[@]}")
    RAN=only
    if cv "$@" "${cargs[@]}" --only; then return 0; fi
    contains "$(cv_said)" "$DECLINED" || return 1
    [ "$b" != software ] || { RAN=declined; return 1; }
    RAN=all
    if cv "$@" "${cargs[@]}"; then return 0; fi
    contains "$(cv_said)" "$DECLINED" && RAN=declined
    return 1
}

# control BACKEND CHECK ARGS...: runs certval ARGS, the unbroken case, which CHECK (a function)
# must accept. When it does not, records the outcome and returns 1.
control() {
    local b=$1 check=$2 outcome
    shift 2
    if run_both "$b" "$@" && $check; then return 0; fi
    if [ "$RAN" = declined ]; then
        outcome=no; note "$b" "$outcome" "control: $LAST_CMD"$'\n'"$(cat "$CV_ERR")"
    else
        outcome=CTRL; note "$b" "$outcome" "control: $LAST_CMD"$'\n'"$(cv_said)${CHECK_MSG:+$'\n'$CHECK_MSG}"
    fi
    CHECK_MSG=; record "$b" "$outcome"
    return 1
}

# refusal BACKEND EXPECT ARGS...: runs certval ARGS, the broken case, which certval must refuse
# with a message matching EXPECT, an extended regular expression; records the outcome.
refusal() {
    local b=$1 expect=$2 err outcome
    shift 2
    if run_both "$b" "$@"; then
        outcome=ACCEPTED
        note "$b" "$outcome" "$LAST_CMD"$'\n'"$(cat "$CV_OUT")"
        record "$b" "$outcome"; return
    fi
    err=$(cv_said)
    printf '%s\t%s\t%s\t%s\t%s\n' "$OP" "$CASE" "$b" "$RAN" "$err" >> "$REASONS"
    if [ "$RAN" = declined ]; then
        outcome=no; note "$b" "$outcome" "$LAST_CMD"$'\n'"$err"
    elif contains "$err" "$UNDECODABLE" || contains "$err" "$UNDECODABLE_TS"; then
        outcome=DECODE; note "$b" "$outcome" "$LAST_CMD"$'\n'"$err"
    elif ! printf '%s\n' "$err" | grep -Eq -- "$expect"; then
        outcome=REASON; note "$b" "$outcome" "$LAST_CMD"$'\n'"expected: $expect"$'\n'"got: $err"
    elif [ "$RAN" = all ]; then
        outcome=sw; note "$b" "$outcome" "$LAST_CMD"$'\n'"$err"
    else
        outcome=ok
    fi
    record "$b" "$outcome"
}

# ---- checks, run on the control after certval succeeds; each sets CHECK_MSG when it fails

CHECK_MSG=
content_matches() {
    if cmp -s "$CONTENT" "$MSG"; then return 0; fi
    CHECK_MSG="the decrypted content differs from the message"; return 1
}
certval_validates() {
    if ! grep -q 'signature verified, certificate validated' "$CV_OUT"; then
        CHECK_MSG="certval: $(cat "$CV_OUT")"; return 1
    fi
    content_matches
}

# ---- decrypt: openssl encrypts, the message is broken, certval decrypts

# The reasons certval gives. With a key on a PKCS #11 token, a key transport or key agreement the
# module refuses is reported in the module's words, naming the operation, rather than as certval's
# own "failed".
KT_FAILED='key transport failed|PKCS #11 module could not perform RSAES-OAEP decryption'
KA_FAILED='key agreement failed|PKCS #11 module could not perform ECDH'
UNWRAP_FAILED='key unwrap failed'
CONTENT_FAILED='content decryption failed'

# decrypt_case CASE KEY EXPECT MUTATION OPENSSL_ARGS...: openssl encrypts to KEY with
# OPENSSL_ARGS; MUTATION, the arguments of mutate after the file, breaks a copy. A MUTATION of
# "other-key KEY2" breaks nothing and presents KEY's certificate with KEY2's private key.
decrypt_case() {
    CASE=$1; local key=$2 expect=$3 mutation=$4
    shift 4
    logcase "$OP  $CASE"
    local err control=$WORK/control.der broken=$WORK/broken.der b
    if ! err=$(ossl cms -encrypt -binary -in "$MSG" -outform DER -out "$control" -recip "$key.crt" "$@" 2>&1); then
        every_cell OSSL "openssl cms -encrypt -recip $key.crt $*: $err"; return
    fi
    cp "$control" "$broken"
    local key_file=$PKI/$key.key
    case $mutation in
        other-key\ *)
            key_file=$PKI/${mutation#other-key }.key; broken=$control
            archive "the message is unchanged; certval is given $key.crt with ${key_file##*/} in place of $key.key" \
                "$control" "$PKI/$key.crt" "$PKI/$key.key" "$key_file" ;;
        *)
            # shellcheck disable=SC2086
            if ! eval mutate '"$broken"' $mutation; then
                every_cell NOFIELD "not found: $mutation"; return
            fi
            archive "$CHANGE" "$control" "$broken" ;;
    esac
    for b in $BACKENDS; do
        local good=(--cert "$PKI/$key.crt" --key "$PKI/$key.key") bad
        if [ "$b" = pkcs11 ]; then
            case $ON_TOKEN in *" $key "*) ;; *) record "$b" n/a; continue ;; esac
            case $mutation in other-key\ *) record "$b" n/a; continue ;; esac
            good=()
        fi
        bad=(${good[@]+"${good[@]}"})
        [ "$key_file" = "$PKI/$key.key" ] || bad=(--cert "$PKI/$key.crt" --key "$key_file")
        control "$b" content_matches cms decrypt --out "$CONTENT" ${good[@]+"${good[@]}"} --in "$control" || continue
        refusal "$b" "$expect" cms decrypt --out "$CONTENT" ${bad[@]+"${bad[@]}"} --in "$broken"
    done
}

OAEP="-keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256 -keyopt rsa_mgf1_md:sha256"
ECDH="-keyopt ecdh_kdf_md:sha256"

if wanted decrypt; then
    OP=decrypt
    echo "== decrypt (openssl encrypts, the message is broken, certval decrypts)"
    # shellcheck disable=SC2086
    {
        # RSA. PKCS #1 v1.5 goes on with a random key when the padding is bad (RFC 3218), so it
        # fails at content decryption; with AES-GCM, so that the failure does not depend on the
        # random key's CBC padding coming out wrong, which it does not 1 time in 256.
        decrypt_case "rsa2048 pkcs1v15 encryptedKey" rsa2048 "$CONTENT_FAILED" \
            "flip first 'OCTET STRING' '' AT+LEN-1" -aes-256-gcm
        decrypt_case "rsa2048 oaep encryptedKey" rsa2048 "$KT_FAILED" \
            "flip first 'OCTET STRING' '' AT+LEN-1" -aes-256-gcm $OAEP
        decrypt_case "rsa2048 oaep aes-256-gcm named aes-128-gcm" rsa2048 "$CONTENT_FAILED" \
            "set first ':aes-256-gcm' '' AT+LEN-1 06" -aes-256-gcm $OAEP
        decrypt_case "rsa2048 the certificate with another RSA key" rsa2048 \
            "not the certificate's|not the key the certificate contains" \
            "other-key other-rsa2048" -aes-256-gcm $OAEP

        # ECDH. The originator key's first X octet: a point off the curve, which must not reach
        # the key agreement as a point of another curve.
        decrypt_case "p256 originator key off the curve" p256 "$KA_FAILED" \
            "flip first 'BIT STRING' '' AT+5" -aes-256-cbc $ECDH
        decrypt_case "p384 originator key off the curve" p384 "$KA_FAILED" \
            "flip first 'BIT STRING' '' AT+5" -aes-256-gcm -keyopt ecdh_kdf_md:sha384
        decrypt_case "p256 encryptedKey" p256 "$UNWRAP_FAILED" \
            "flip first 'OCTET STRING' '' AT+LEN-1" -aes-256-cbc $ECDH
        decrypt_case "p256 sha256 KDF named sha384" p256 "$UNWRAP_FAILED" \
            "set first ':dhSinglePass-stdDH-sha256kdf-scheme' '' AT+LEN-1 02" -aes-256-cbc $ECDH
        decrypt_case "p256 aes256-wrap named aes128-wrap" p256 "$UNWRAP_FAILED" \
            "set first ':id-aes256-wrap' '' AT+LEN-1 05" -aes-256-cbc $ECDH
        decrypt_case "p256 aes-256-cbc named aes-128-cbc" p256 "$CONTENT_FAILED" \
            "set first ':aes-256-cbc' '' AT+LEN-1 02" -aes-256-cbc $ECDH

        # Content. The CBC case changes the last octet of the next-to-last ciphertext block, which
        # changes the padding length octet of the last plaintext block and nothing else.
        decrypt_case "aes-256-cbc padding" p256 "$CONTENT_FAILED" \
            "flip last 'prim: cont [ 0 ]' '' AT+LEN-17" -aes-256-cbc $ECDH
        decrypt_case "aes-256-gcm tag" p256 "$CONTENT_FAILED" \
            "flip last 'OCTET STRING' '' AT+LEN-1" -aes-256-gcm $ECDH
        decrypt_case "aes-256-gcm ciphertext" p256 "$CONTENT_FAILED" \
            "flip last 'prim: cont [ 0 ]' '' AT" -aes-256-gcm $ECDH
        decrypt_case "aes-256-gcm nonce" p256 "$CONTENT_FAILED" \
            "flip first 'OCTET STRING' ':aes-256-gcm' AT" -aes-256-gcm $ECDH
        decrypt_case "aes-256-gcm 16-octet tag, icvLen 12" p256 "where GCMParameters gives 12" \
            "set first 'INTEGER' ':aes-256-gcm' AT 0c" -aes-256-gcm $ECDH
        decrypt_case "aes-256-gcm icvLen 8" p256 "RFC 5084 allows 12 to 16" \
            "set first 'INTEGER' ':aes-256-gcm' AT 08" -aes-256-gcm $ECDH

        # ML-KEM. A changed ciphertext decapsulates, implicitly rejected, to a key that unwraps
        # nothing.
        for k in $KEM_KEYS; do
            decrypt_case "$k kemct" "$k" "$UNWRAP_FAILED" \
                "flip first 'OCTET STRING' '' AT+100" -aes-256-gcm
            decrypt_case "$k encryptedKey" "$k" "$UNWRAP_FAILED" \
                "flip first 'OCTET STRING' ':id-aes256-wrap' AT+LEN-1" -aes-256-gcm
            decrypt_case "$k hkdf-sha256 named hkdf-sha384" "$k" "$UNWRAP_FAILED" \
                "flip first ':HKDF-SHA256' '' AT+LEN-1" -aes-256-gcm
            decrypt_case "$k kekLength 16 with aes256-wrap" "$k" "kekLength does not match" \
                "set first 'INTEGER' ':HKDF-SHA256' AT 10" -aes-256-gcm
        done
    }
fi

# ---- verify: openssl signs, the message is broken, certval verifies and validates

SIG_FAILED='Signature verification failure'
DIGEST_FAILED='message digest does not match'

# verify_case CASE KEY EXPECT MUTATION OPENSSL_ARGS...: openssl signs with KEY's key and
# certificate (KEY may name another certificate as KEY:CERT) and OPENSSL_ARGS; MUTATION, the
# arguments of mutate after the file, breaks a copy. A MUTATION of "content" signs detached and
# breaks the content instead. With "none" nothing is broken: CERT is KEY-from-CA, and the control
# validates against CA's certificate where the broken run validates against the test CA's.
verify_case() {
    CASE=$1; local key=${2%%:*} cert=${2#*:} expect=$3 mutation=$4
    shift 4
    [ "$cert" != "$2" ] || cert=$key
    logcase "$OP  $CASE"
    local err control=$WORK/control.der broken=$WORK/broken.der b
    if ! err=$(ossl cms -sign -binary -in "$MSG" -signer "$cert.crt" -inkey "$key.key" -outform DER -out "$control" "$@" 2>&1); then
        every_cell OSSL "openssl cms -sign -signer $cert.crt $*: $err"; return
    fi
    cp "$control" "$broken"
    case $mutation in
        none)
            archive "the message is unchanged; the control validates against ${cert#*-from-}.crt, the broken run against ca.crt" \
                "$control" "$PKI/$cert.crt" "$PKI/${cert#*-from-}.crt" "$PKI/ca.crt" ;;
        content)
            sed 's/openssl-tamper/openssl-Tamper/' "$MSG" > "$WORK/content.txt"
            lognote "the detached content changed: $WORK/content.txt"
            archive "the message is unchanged; the control verifies content-control.txt, the broken run content-broken.txt"$'\n\n'"$(diff "$MSG" "$WORK/content.txt" || true)" \
                "$control" "content-control.txt=$MSG" "content-broken.txt=$WORK/content.txt" ;;
        *)
            # shellcheck disable=SC2086
            if ! eval mutate '"$broken"' $mutation; then
                every_cell NOFIELD "not found: $mutation"; return
            fi
            archive "$CHANGE" "$control" "$broken" ;;
    esac
    local anchor=$PKI/ca.crt good=() bad=()
    case $mutation in
        # The certificate's own CA, which the control validates against.
        none) anchor=$PKI/${cert#*-from-}.crt ;;
        content) good=(--content "$MSG"); bad=(--content "$WORK/content.txt") ;;
    esac
    for b in $BACKENDS; do
        if [ "$b" = pkcs11 ]; then record "$b" n/a; continue; fi
        control "$b" certval_validates cms verify --anchor "$anchor" --out "$CONTENT" ${good[@]+"${good[@]}"} --in "$control" || continue
        refusal "$b" "$expect" cms verify --anchor "$PKI/ca.crt" --out "$CONTENT" ${bad[@]+"${bad[@]}"} --in "$broken"
    done
}

if wanted verify; then
    OP=verify
    echo "== verify (openssl signs, the message is broken, certval verifies and validates)"
    # The signature is the last OCTET STRING of a message openssl signs: one SignerInfo, no
    # unsigned attributes. The content is the first.
    SIGNATURE="flip last 'OCTET STRING' '' AT+LEN-1"
    CONTENT_OCTET="flip first 'OCTET STRING' '' AT+10"
    verify_case "rsa2048 pkcs1v15 signature" rsa2048 "$SIG_FAILED" "$SIGNATURE" -nodetach -md sha256
    verify_case "rsa2048 pss signature" rsa2048 "$SIG_FAILED" "$SIGNATURE" -nodetach -md sha256 \
        -keyopt rsa_padding_mode:pss -keyopt rsa_pss_saltlen:digest
    verify_case "p256 ecdsa signature" p256 "$SIG_FAILED" "$SIGNATURE" -nodetach -md sha256
    verify_case "p384 ecdsa signature" p384 "$SIG_FAILED" "$SIGNATURE" -nodetach -md sha384
    for k in $DSA_KEYS; do
        verify_case "$k signature" "$k" "$SIG_FAILED" "$SIGNATURE" -nodetach -md sha512
    done
    verify_case "p256 content" p256 "$DIGEST_FAILED" "$CONTENT_OCTET" -nodetach -md sha256
    verify_case "p256 content, without signed attributes" p256 "$SIG_FAILED" "$CONTENT_OCTET" \
        -nodetach -md sha256 -noattr
    verify_case "p256 detached content" p256 "$DIGEST_FAILED" content -md sha256
    verify_case "p256 messageDigest attribute" p256 "$DIGEST_FAILED" \
        "flip first 'OCTET STRING' ':messageDigest' AT+LEN-1" -nodetach -md sha256
    verify_case "p256 signingTime attribute" p256 "$SIG_FAILED" \
        "flip first 'UTCTIME' ':signingTime' AT+3" -nodetach -md sha256
    verify_case "p256 content-type attribute names signedData" p256 "content-type attribute" \
        "set first ':pkcs7-data' ':contentType' AT+LEN-1 02" -nodetach -md sha256
    # The SignerInfo's digestAlgorithm is the last sha384 OID; the SignedData's set is left alone.
    verify_case "p384 sha256 digestAlgorithm with ecdsa-with-SHA384" p384 "digestAlgorithm with a" \
        "set last ':sha384' '' AT+LEN-1 01" -nodetach -md sha384
    verify_case "p256 signer from a CA with the anchor's name and another key" p256:p256-from-same-name \
        "$SIG_FAILED|PathValidationError" none -nodetach -md sha256
    verify_case "p256 signer from another CA" p256:p256-from-other \
        "PathValidationError|path" none -nodetach -md sha256
fi

# ---- ts: openssl requests and answers, the response is broken, certval verifies

# openssl's authority, answering under TS_POLICY with an ESSCertIDv2 attribute.
TS_POLICY=1.3.6.1.4.1.37623.99.1
if wanted ts; then
    {
        printf '[tsa]\ndefault_tsa = tsa1\n[tsa1]\nserial = %s\ncrypto_device = builtin\n' "$(windows_path "$PKI/tsa.serial")"
        printf 'signer_digest = sha256\ndefault_policy = %s\ndigests = sha256, sha384, sha512\n' "$TS_POLICY"
        printf 'accuracy = secs:1\nordering = no\ntsa_name = yes\ness_cert_id_chain = no\ness_cert_id_alg = sha256\n'
    } > "$PKI/ts.cnf"
    echo 01 > "$PKI/tsa.serial"
    printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$PKI/tsa.ext"
    for k in $RSA_KEYS $EC_KEYS; do
        ossl x509 -req -in "$k.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
            -extfile tsa.ext -out "tsa-$k.crt" 2>/dev/null
    done
    ossl x509 -req -in p256.csr -CA other.crt -CAkey other.key -CAcreateserial -days 2 \
        -extfile tsa.ext -out tsa-p256-from-other.crt 2>/dev/null
fi

# tst_mutate FILE MODE WHICH PATTERN AFTER POSITION [VALUE]: mutate, for a field of the TSTInfo,
# which asn1parse shows only as the eContent's OCTET STRING: finds that OCTET STRING, parses inside
# it with -strparse, and changes the octet at POSITION within the field found there, the first or
# last (WHICH) holding PATTERN after the first line holding AFTER when one is given.
tst_mutate() {
    local file=$1 mode=$2 which=$3 pattern=$4 after=$5 position=$6 value=${7:-} hdr inner base at old
    hdr=$("$OPENSSL" asn1parse -inform DER -in "$file" | awk '
        seen && index($0, "OCTET STRING") {
            split($0, f, ":"); o = f[1] + 0
            match($0, /hl= *[0-9]+/); h = substr($0, RSTART + 3, RLENGTH - 3) + 0
            print o " " h; exit
        }
        index($0, ":id-smime-ct-TSTInfo") { seen = 1 }')
    [ -n "$hdr" ] || return 1
    read -r hdr base <<< "$hdr"
    base=$((hdr + base))
    inner=$("$OPENSSL" asn1parse -inform DER -in "$file" -strparse "$hdr" | awk -v p="$pattern" -v a="$after" -v w="$which" '
        a != "" && !seen { if (index($0, a)) seen = 1; next }
        index($0, p) {
            split($0, f, ":"); o = f[1] + 0
            match($0, /hl= *[0-9]+/); h = substr($0, RSTART + 3, RLENGTH - 3) + 0
            match($0, / l= *[0-9]+/); l = substr($0, RSTART + 3, RLENGTH - 3) + 0
            r = (o + h) " " l
            if (w == "first") { print r; exit }
        }
        END { if (w == "last" && r != "") print r }')
    [ -n "$inner" ] || return 1
    # shellcheck disable=SC2034 # AT and LEN are read by the POSITION expression
    read -r AT LEN <<< "$inner"
    AT=$((base + AT))
    at=$((position))
    old=$(octet "$file" "$at")
    case $mode in
        flip) value=$(printf '%02x' $((0x$old ^ 1))) ;;
        set) ;;
    esac
    poke "$file" "$at" "$value"
    CHANGE="octet $at (TSTInfo's $which \"$pattern\"${after:+ after \"$after\"}): $old -> $value"
    lognote "$CHANGE"
}

certval_ts_verified() {
    if grep -qx 'Verified' "$CV_OUT"; then return 0; fi
    CHECK_MSG="certval: $(cat "$CV_OUT")"; return 1
}

# ts_case CASE KEY EXPECT MUTATION: openssl answers a request with KEY's key and authority
# certificate (KEY may name another certificate as KEY:CERT); MUTATION, mutate's arguments after
# the file, or tst_mutate's after "tst", breaks a copy. With "none" nothing is broken: CERT is
# tsa-KEY-from-CA, and the control validates against CA's certificate where the broken run
# validates against the test CA's.
ts_case() {
    CASE=$1; local key=${2%%:*} cert=${2#*:} expect=$3 mutation=$4
    [ "$cert" != "$2" ] || cert=tsa-$key
    logcase "$OP  $CASE"
    local err control=$WORK/control.der broken=$WORK/broken.der query=$WORK/ts.tsq b
    if ! err=$(ossl ts -query -data "$MSG" -sha256 -cert -out "$query" 2>&1); then
        every_cell OSSL "openssl ts -query: $err"; return
    fi
    if ! err=$(ossl ts -reply -config "$(windows_path "$PKI/ts.cnf")" -queryfile "$query" \
            -inkey "$key.key" -signer "$cert.crt" -out "$control" 2>&1); then
        every_cell OSSL "openssl ts -reply -signer $cert.crt: $err"; return
    fi
    cp "$control" "$broken"
    case $mutation in
        none)
            archive "the response is unchanged; the control validates against ${cert#*-from-}.crt, the broken run against ca.crt" \
                "$control" "$query" "$PKI/$cert.crt" "$PKI/${cert#*-from-}.crt" "$PKI/ca.crt" ;;
        tst\ *)
            # shellcheck disable=SC2086
            if ! eval tst_mutate '"$broken"' ${mutation#tst }; then
                every_cell NOFIELD "not found: $mutation"; return
            fi
            archive "$CHANGE" "$control" "$broken" "$query" ;;
        *)
            # shellcheck disable=SC2086
            if ! eval mutate '"$broken"' $mutation; then
                every_cell NOFIELD "not found: $mutation"; return
            fi
            archive "$CHANGE" "$control" "$broken" "$query" ;;
    esac
    local anchor=$PKI/ca.crt
    [ "$mutation" != none ] || anchor=$PKI/${cert#*-from-}.crt
    for b in $BACKENDS; do
        # certval holds no key here: a token's signature is verified with its certificate's key.
        if [ "$b" = pkcs11 ]; then record "$b" n/a; continue; fi
        control "$b" certval_ts_verified ts verify --query "$query" --anchor "$anchor" --in "$control" || continue
        refusal "$b" "$expect" ts verify --query "$query" --anchor "$PKI/ca.crt" --in "$broken"
    done
}

if wanted ts; then
    OP=ts
    echo "== ts (openssl requests and answers, the response is broken, certval verifies)"
    # The status is the response's first INTEGER; the token's signature its last OCTET STRING
    # (one SignerInfo, no unsigned attributes).
    ts_case "p256 status rejection" p256 "status is 2, not granted" \
        "set first 'INTEGER' '' AT 02"
    ts_case "rsa2048 signature" rsa2048 "$SIG_FAILED" "flip last 'OCTET STRING' '' AT+LEN-1"
    ts_case "p256 signature" p256 "$SIG_FAILED" "flip last 'OCTET STRING' '' AT+LEN-1"
    ts_case "p384 signature" p384 "$SIG_FAILED" "flip last 'OCTET STRING' '' AT+LEN-1"
    ts_case "p256 imprint" p256 "messageImprint is not the digest" \
        "tst flip first 'OCTET STRING' '' AT+LEN-1"
    # The nonce is the TSTInfo's last INTEGER: after the version, the serial number and accuracy.
    ts_case "p256 nonce" p256 "does not carry the nonce" "tst flip last 'INTEGER' '' AT+LEN-1"
    # The year's last digit, one later: a genTime in the future, refused before the signature.
    ts_case "p256 genTime" p256 "is in the future" "tst flip first 'GENERALIZEDTIME' '' AT+3"
    ts_case "p256 policy" p256 "$DIGEST_FAILED" "tst flip first 'OBJECT' '' AT+LEN-1"
    # The serial number is the TSTInfo's first INTEGER after the imprint.
    ts_case "p256 serial number" p256 "$DIGEST_FAILED" "tst flip first 'INTEGER' 'OCTET STRING' AT+LEN-1"
    # certval-cms checks the attribute against the signer's certificate before the signature, so the
    # change is refused as an attribute that names another certificate.
    ts_case "p256 ESSCertIDv2 attribute" p256 "does not identify the signer's certificate" \
        "flip first 'OCTET STRING' ':id-smime-aa-signingCertificateV2' AT+LEN-1"
    ts_case "p256 eContentType" p256 "content-type attribute|not id-ct-TSTInfo" \
        "set first ':id-smime-ct-TSTInfo' '' AT+LEN-1 02"
    ts_case "p256 authority from another CA" p256:tsa-p256-from-other "PathValidationError|path" none
fi

# ---- pkcs12: openssl writes a PKCS #12 file, the file is broken, certval inspects it

P12_PASSWORD='certval openssl-tamper'
P12_MAC_FAILED='MAC verification failed'
# A wrong key or a changed last block leaves bad padding, except 1 time in 256, when what was
# decrypted then fails to decode: as the safe's contents, or as the PKCS #8 key.
P12_SAFE_FAILED='PKCS#5 decryption failed|ASN.1 error'
P12_KEY_FAILED='PKCS#5 decryption failed|not a PKCS #8 private key'

# p12_cell OUTCOME: the case's cell, which is software's; every other choice's is n/a.
p12_cell() {
    local b
    for b in $BACKENDS; do
        if [ "$b" = software ]; then record "$b" "$1"; else record "$b" n/a; fi
    done
}

# nested_mutate FILE HOPS WHICH PATTERN AFTER POSITION: as mutate with MODE flip, for a field of
# the DER that FILE carries inside OCTET STRINGs. HOPS names the OCTET STRINGs to go through,
# outermost first, each as the first or last in the listing of the one before: "first" for the
# authenticated safe, "first last" for the safe contents its last ContentInfo holds. Without
# HOPS the field is FILE's own. The octet is changed in FILE itself.
nested_mutate() {
    local file=$1 hops=$2 which=$3 pattern=$4 after=$5 position=$6
    local base=0 current=$1 hop depth=0 at old value
    for hop in $hops; do
        locate "$current" "$hop" "OCTET STRING" || return 1
        depth=$((depth + 1))
        dd if="$current" of="$WORK/nested$depth.der" bs=1 skip="$AT" count="$LEN" 2>/dev/null
        base=$((base + AT))
        current=$WORK/nested$depth.der
    done
    locate "$current" "$which" "$pattern" "$after" || return 1
    at=$((base + (position)))
    old=$(octet "$file" "$at")
    value=$(printf '%02x' $((0x$old ^ 1)))
    poke "$file" "$at" "$value"
    CHANGE="octet $at ($which \"$pattern\"${after:+ after \"$after\"}${hops:+, inside the $hops OCTET STRING}): $old -> $value"
    lognote "$CHANGE"
}

# p12_case CASE EXPECT HOPS WHICH PATTERN AFTER POSITION OPENSSL_ARGS...: openssl exports p256's
# key and certificate with OPENSSL_ARGS; the field (see nested_mutate) is changed in a copy, which
# certval pkcs12 inspect must refuse with a message matching EXPECT.
p12_case() {
    CASE=$1; local expect=$2 hops=$3 which=$4 pattern=$5 after=$6 position=$7
    shift 7
    logcase "$OP  $CASE"
    local err outcome control=$WORK/control.der broken=$WORK/broken.der
    if ! err=$(ossl pkcs12 -export -in p256.crt -inkey p256.key -out "$control" \
            -passout "pass:$P12_PASSWORD" "$@" 2>&1); then
        p12_cell OSSL; note "-" OSSL "openssl pkcs12 -export $*: $err"; return
    fi
    if ! cv pkcs12 inspect "$control" --password "$P12_PASSWORD" \
            || ! grep -q 'Subject:     CN=p256' "$CV_OUT"; then
        p12_cell CTRL; note software CTRL "control: $LAST_CMD"$'\n'"$(cv_said)"; return
    fi
    cp "$control" "$broken"
    if ! nested_mutate "$broken" "$hops" "$which" "$pattern" "$after" "$position"; then
        p12_cell NOFIELD
        note "-" NOFIELD "not found: $which \"$pattern\"${after:+ after \"$after\"}${hops:+ inside the $hops OCTET STRING}"
        return
    fi
    archive "$CHANGE" "$control" "$broken"
    if cv pkcs12 inspect "$broken" --password "$P12_PASSWORD"; then
        outcome=ACCEPTED; note software "$outcome" "$LAST_CMD"$'\n'"$CHANGE"$'\n'"$(cat "$CV_OUT")"
        p12_cell "$outcome"; return
    fi
    err=$(cv_said)
    printf '%s\t%s\t%s\t%s\t%s\n' "$OP" "$CASE" software only "$err" >> "$REASONS"
    if contains "$err" 'not a PKCS #12 file'; then
        outcome=DECODE; note software "$outcome" "$LAST_CMD"$'\n'"$CHANGE"$'\n'"$err"
    elif ! printf '%s\n' "$err" | grep -Eq -- "$expect"; then
        outcome=REASON; note software "$outcome" "$LAST_CMD"$'\n'"$CHANGE"$'\n'"expected: $expect"$'\n'"got: $err"
    else
        outcome=ok
    fi
    p12_cell "$outcome"
}

P12_LEFT_OUT=
if wanted pkcs12; then
    case " $BACKENDS " in
        *" software "*) ;;
        *) P12_LEFT_OUT="left out: pkcs12 (it takes no --crypto and runs as software, which is not among the choices)" ;;
    esac
fi
if wanted pkcs12 && [ -z "$P12_LEFT_OUT" ]; then
    OP=pkcs12
    echo "== pkcs12 (openssl writes a PKCS #12 file, the file is broken, certval inspects it)"
    # Under a MAC, every change is refused by the MAC. The MAC's value is the first OCTET STRING
    # after its digest algorithm, its salt the file's last OCTET STRING and its iteration count
    # the file's last INTEGER; the PBKDF2 salt of the encrypted safe is a field the MAC covers.
    p12_case "MAC value" "$P12_MAC_FAILED" "" first 'OCTET STRING' ':sha256' 'AT + LEN - 1' \
        -certpbe AES-256-CBC -keypbe AES-256-CBC -macalg SHA256
    p12_case "MAC salt" "$P12_MAC_FAILED" "" last 'OCTET STRING' '' 'AT' \
        -certpbe AES-256-CBC -keypbe AES-256-CBC -macalg SHA256
    p12_case "MAC iteration count" "$P12_MAC_FAILED" "" last 'INTEGER' '' 'AT + LEN - 1' \
        -certpbe AES-256-CBC -keypbe AES-256-CBC -macalg SHA256
    p12_case "content under the MAC" "$P12_MAC_FAILED" first first 'OCTET STRING' ':PBKDF2' 'AT' \
        -certpbe AES-256-CBC -keypbe AES-256-CBC -macalg SHA256
    # Without a MAC the change reaches the decryption. The encrypted safe is the authenticated
    # safe's first ContentInfo: its ciphertext is the [0] after the cipher, and its PBKDF2 salt
    # and iteration count and the cipher's IV precede it. The IV's first octet decides the first
    # octet of what is decrypted, the SEQUENCE tag of the safe's contents.
    p12_case "no MAC: encrypted safe ciphertext" "$P12_SAFE_FAILED" first \
        first 'cont [ 0 ]' ':aes-256-cbc' 'AT + LEN - 1' -nomac -certpbe AES-256-CBC -keypbe AES-256-CBC
    p12_case "no MAC: encrypted safe salt" "$P12_SAFE_FAILED" first \
        first 'OCTET STRING' ':PBKDF2' 'AT' -nomac -certpbe AES-256-CBC -keypbe AES-256-CBC
    p12_case "no MAC: encrypted safe IV" "$P12_SAFE_FAILED" first \
        first 'OCTET STRING' ':aes-256-cbc' 'AT' -nomac -certpbe AES-256-CBC -keypbe AES-256-CBC
    p12_case "no MAC: encrypted safe iteration count" "$P12_SAFE_FAILED" first \
        first 'INTEGER' ':PBKDF2' 'AT + LEN - 1' -nomac -certpbe AES-256-CBC -keypbe AES-256-CBC
    # The shrouded key is in the safe contents that the authenticated safe's last ContentInfo
    # holds in an OCTET STRING: after the cipher come its IV and then the ciphertext.
    p12_case "no MAC: shrouded key ciphertext" "$P12_KEY_FAILED" "first last" \
        second 'OCTET STRING' ':aes-256-cbc' 'AT + LEN - 1' -nomac -certpbe AES-256-CBC -keypbe AES-256-CBC
    p12_case "no MAC: shrouded key salt" "$P12_KEY_FAILED" "first last" \
        first 'OCTET STRING' ':PBKDF2' 'AT' -nomac -certpbe AES-256-CBC -keypbe AES-256-CBC
    p12_case "no MAC: shrouded key IV" "$P12_KEY_FAILED" "first last" \
        first 'OCTET STRING' ':aes-256-cbc' 'AT' -nomac -certpbe AES-256-CBC -keypbe AES-256-CBC
    p12_case "no MAC: shrouded key iteration count" "$P12_KEY_FAILED" "first last" \
        first 'INTEGER' ':PBKDF2' 'AT + LEN - 1' -nomac -certpbe AES-256-CBC -keypbe AES-256-CBC
fi

# ---- the matrix

{
    echo "certval: $CERTVAL"
    [ -z "$AWSLC_LINE" ] || echo "aws-lc:  $(printf '%s\n' "$AWSLC_LINE" | sed 's/^aws-lc *//')"
    [ -z "$FIPS_LIB_DIR" ] || echo "FIPS module library: $FIPS_LIB_DIR"
    echo "openssl: $OPENSSL ($("$OPENSSL" version))"
    echo "choices: $BACKENDS"
    [ "$PQ_SIG" = 1 ] || echo "left out: ML-DSA (openssl $version is older than 3.5)"
    [ "$PQ_KEM" = 1 ] || echo "left out: ML-KEM (openssl $version is older than 3.6)"
    [ -z "$P12_LEFT_OUT" ] || echo "$P12_LEFT_OUT"
    echo
    awk -F '\t' -v backends="$BACKENDS" '
        BEGIN { nb = split(backends, b, " "); w = 52 }
        {
            row = $1 "  " $2
            if (!(row in seen)) { seen[row] = 1; rows[++nr] = row; if (length(row) > w) w = length(row) }
            cell[row, $3] = $4
            count[$4]++
        }
        END {
            printf "%-" w "s", ""
            for (i = 1; i <= nb; i++) printf "  %-18s", b[i]
            printf "\n"
            for (r = 1; r <= nr; r++) {
                printf "%-" w "s", rows[r]
                for (i = 1; i <= nb; i++) printf "  %-18s", ((rows[r], b[i]) in cell ? cell[rows[r], b[i]] : "-")
                printf "\n"
            }
            printf "\ncells:"
            for (o in count) printf "  %s %d", o, count[o]
            printf "\n"
        }' "$RESULTS"
} > "$WORK/summary.txt"

cat "$WORK/summary.txt"
echo
echo "results: $WORK/summary.txt, $RESULTS; explanations: $REPORT; refusals: $REASONS"
if grep -qE $'\t(ACCEPTED|REASON|DECODE|CTRL|NOFIELD|OSSL)$' "$RESULTS"; then exit 1; fi
exit 0
