#!/usr/bin/env bash
# Runs certval (certval-cli's command) against openssl: `certval cms` and `openssl cms` against
# each other for the four operations both provide, `certval ca`'s certificates, CRLs and OCSP
# responses checked by openssl, `certval tls server` judging the client certificate
# `openssl s_client` presents, and `certval pkcs12` and `openssl pkcs12` reading each other's
# files, under every --crypto choice the certval binary offers, and reports
# a matrix of what each choice did with each case.
#
#   decrypt  openssl encrypts, certval decrypts: RSA key transport (PKCS #1 v1.5, OAEP with
#            SHA-1/256/384/512), ECDH on P-256/384/521 with each X9.63 KDF hash, standard and
#            cofactor, ML-KEM-512/768/1024,
#            AES-CBC and AES-GCM content, and one message to several recipients
#   encrypt  certval encrypts, openssl decrypts: the same recipient types, plus each key wrap and
#            user keying material
#   sign     certval signs, openssl verifies: RSA PKCS #1 v1.5 and PSS, ECDSA on each curve, ML-DSA,
#            each digest, detached, PEM, without the signer's certificate, without ESSCertIDv2
#   verify   openssl signs, certval verifies and validates against the test CA: the same signers,
#            PSS with a maximal salt, detached, without signed attributes, PEM
#   issue    certval ca issue, openssl verifies: a CA for each RSA, EC and ML-DSA key (its
#            certificate issued by the test CA) issues a certificate from an openssl request, RSA
#            also with PSS, and P-256 from an ML-KEM public key
#   crl      certval ca crl, openssl verifies the CRL with the CA's certificate and finds the
#            revoked serial number in it, from the same CAs
#   ocsp     certval ca ocsp answers an openssl request (with a nonce) about a serial number it
#            reports revoked, openssl verifies the response against the saved request; from the
#            same CAs, and from a delegated responder of the P-256 CA
#   req      certval req signs a certificate request, which openssl req -verify accepts, and with
#            --x509 a self-signed certificate, which openssl verify accepts: each RSA, EC and ML-DSA
#            key, RSA also with PSS. pkcs11 is n/a: req takes no key on a token yet
#   ts       openssl makes a timestamp request and answers it as the authority (openssl ts -query
#            and -reply), certval ts verify verifies the response and openssl ts -verify agrees: an
#            authority for each RSA and EC key, with each imprint digest, as the answer to the
#            request, over the message and over its digest, with a v1 (SHA-1) ESSCertID, a
#            requested policy, no nonce, without the authority's certificate (given with --chain),
#            and the token alone. ML-DSA authorities are left out: openssl ts cannot sign with
#            ML-DSA. pkcs11 is n/a: certval holds no key, the token's signature is verified.
#            And the other way round: certval ts query makes the request (each digest, a policy,
#            no nonce, no certReq), openssl answers it, and openssl ts -verify and certval ts
#            verify both accept the response
#   tls      certval tls server takes one connection from openssl s_client and judges the client
#            certificate it presents, on a loopback port the server picks: a certificate for each
#            RSA, EC and ML-DSA key under TLS 1.3, RSA and P-256 under TLS 1.2, and two it must
#            reject, a certificate under another CA and no certificate at all. The --crypto choice
#            verifies the client's certificates and its handshake signature; the server's own key
#            is a file that AWS-LC signs with under every choice, so pkcs11 needs no key on the
#            token. And the other way round: certval tls client connects to openssl s_server,
#            which requires a certificate, and the --crypto choice signs the handshake with each
#            of the same keys, on the token for pkcs11; openssl must verify the certificate and
#            the signature, refuse a certificate under another CA, which certval must report, and
#            certval must say so when openssl asks for none
#   pkcs12   certval pkcs12 create writes a PKCS #12 file and openssl pkcs12 reads it, giving back
#            the certificate and the key that went in: each RSA, EC and ML-DSA key, each --kdf,
#            --enc and --mac, CA certificates and a friendly name, and a wrong password openssl
#            must refuse. And the other way round: openssl pkcs12 -export writes and certval
#            pkcs12 inspect reads, with each cipher and MAC digest, CA certificates and a name, no
#            MAC, certificates left in the clear, an empty password, and a wrong password certval
#            must refuse. PBMAC1 and a key left unshrouded are what certval does not read
#            (unsupported). With a certval built with the legacy feature, 3DES, RC2 and a SHA-1
#            MAC go both ways too, RC2 when openssl has its legacy provider. pkcs12 takes no
#            --crypto, since certval-pkcs12 performs its own password-based encryption and MAC:
#            its cells are software's, every other choice's are n/a, and it is left out when
#            software is not among the choices
#
# A test CA and keys are made with openssl in WORKDIR. ML-DSA needs openssl 3.5, and ML-KEM in CMS
# 3.6; with an older openssl those cases are left out and the summary says so. One case is not
# supported by any choice: ECDH with openssl's default SHA-1 KDF, which certval-cms does not
# offer.
#
# On Windows the script runs under Git for Windows' bash, with a certval.exe built there (the
# openssl choice is not offered on Windows). Git's own openssl is 3.1, which leaves ML-DSA and
# ML-KEM out; -s names a newer one, such as the OpenSSL winget installs.
#
# A certval built with --no-default-features --features awslc-fips runs --crypto aws-lc on
# AWS-LC's FIPS module. Linux links the module statically. On macOS and Windows it is a shared
# library, which a release ships beside the binary but cargo leaves under its build directory, so a
# certval built with cargo does not start on its own. Then the script finds the library under
# build/aws-lc-fips-sys-*/out/build/artifacts beside the binary (or in --fips-lib-dir) and runs
# certval, and only certval, with that directory on DYLD_LIBRARY_PATH (macOS) or PATH (Windows).
# The summary says which aws-lc the binary has, from `certval list-crypto`.
#
# Each case runs first with --only, so that the choice alone performs it. When that fails, it runs
# again without --only, with software behind the choice:
#
#   ok           the choice performed it alone, and openssl agrees with the result
#   sw           the choice declined part of it and software answered (e.g. GCM under
#                Security.framework)
#   no           the choice declined, and software could not stand in, because the choice's own
#                key performs the operation (e.g. ECDSA on P-256 with SHA-384 under AWS-LC)
#   n/a          the choice has no key for it (PKCS #11 holds only the keys pkcs11-tool can import)
#   unsupported  certval does not support the case under any choice (ECDH with the SHA-1 KDF)
#   FAIL         certval failed for a reason other than declining
#   DIFFER       certval succeeded and openssl did not accept or match the result, or certval
#                succeeded with an unsupported case
#   OSSL         openssl could not make the input for the case (the row is openssl's limit)
#
# Usage:
#   scripts/openssl-interop.sh [-c CERTVAL] [-s OPENSSL] [-w WORKDIR] [--crypto LIST]
#                              [--ops decrypt,encrypt,sign,verify,issue,crl,ocsp,req,ts,
#                               tls,pkcs12]
#                              [--pkcs11-module FILE] [--pkcs11-token LABEL] [--pkcs11-pin PIN]
#                              [--log FILE] [--fips-lib-dir DIR]
#
#   -c CERTVAL        the certval binary, built with the openssl feature to include that choice;
#                     defaults to $CERTVAL, then certval on PATH
#   -s OPENSSL        the openssl binary; defaults to $OPENSSL, then openssl on PATH
#   -w WORKDIR        where the keys, messages and results go; defaults to a new directory under
#                     $TMPDIR
#   --crypto LIST     the --crypto choices to run; defaults to every one the binary offers, without
#                     pkcs11 when no module is named
#   --ops LIST        run only these operations; issue, crl and ocsp are left out of the default
#                     when the certval binary has no `ca` command, req when it has no `req`, ts
#                     when it has no `ts`, tls when it has no `tls server`, and pkcs12 when it
#                     has no `pkcs12`
#   --pkcs11-module, --pkcs11-token, --pkcs11-pin
#                     the module, token label and user PIN for pkcs11; default to
#                     $CERTVAL_PKCS11_MODULE, $CERTVAL_PKCS11_TOKEN_LABEL and
#                     $CERTVAL_PKCS11_USER_PIN, as certval-pkcs11's env script sets them
#   --log FILE        writes every openssl, certval and pkcs11-tool command the script runs to FILE,
#                     under a comment line for each case, ready to paste into a shell (the PIN
#                     included)
#   --fips-lib-dir DIR
#                     the directory holding AWS-LC's FIPS module (libaws_lc_fips_*_crypto.dylib on
#                     macOS, aws_lc_fips_*_crypto.dll on Windows), for a certval that does not
#                     start on its own; by default it is looked for beside the binary as above
#
# For pkcs11, the keys are put on the token with pkcs11-tool (OpenSC) as token objects with an ID of
# this run's own, and removed when the script exits. ML-KEM keys go on with SoftHSM's softhsm2-util,
# which keeps the seed that pkcs11-tool drops and SoftHSM needs to decapsulate (see softhsm_util). Decrypting takes the key by the
# message's recipient identifiers and signing by --cert, as `certval cms` does without --key. Each
# is put on a second time with its CA certificate, for issue, crl and ocsp, which take the CA's key
# by --cert as well. The delegated OCSP responder's key stays a file, so pkcs11 is n/a for it.
#
# Exit status: 0 when every cell is ok, sw, no, n/a or unsupported; 1 when any is FAIL, DIFFER or
# OSSL; 2 on a usage error. Every non-ok cell's commands and messages are in WORKDIR/report.txt, the
# matrix in WORKDIR/summary.txt and one line per cell in WORKDIR/results.tsv.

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
        --fips-lib-dir) FIPS_LIB_DIR=$2; shift 2 ;;
        -h|--help) usage ;;
        *) echo "unknown argument: $1" >&2; usage ;;
    esac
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
[ -n "$WORK" ] || WORK=$(mktemp -d "${TMPDIR:-/tmp}/certval-openssl-interop.XXXXXX")
mkdir -p "$WORK"
WORK=$(cd "$WORK" && pwd)
PKI=$WORK/pki
mkdir -p "$PKI"
REPORT=$WORK/report.txt
RESULTS=$WORK/results.tsv
: > "$REPORT"
: > "$RESULTS"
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

# issue, crl and ocsp need `certval ca`, which older binaries do not have.
HAS_CA=0
certval ca -h >/dev/null 2>&1 && HAS_CA=1
HAS_REQ=0
certval req -h >/dev/null 2>&1 && HAS_REQ=1
HAS_TS=0
certval ts verify -h >/dev/null 2>&1 && HAS_TS=1
HAS_TLS=0
certval tls server -h >/dev/null 2>&1 && HAS_TLS=1
HAS_P12=0
certval pkcs12 inspect -h >/dev/null 2>&1 && HAS_P12=1
if [ -z "$OPS" ]; then
    OPS=decrypt,encrypt,sign,verify
    if [ "$HAS_CA" = 1 ]; then OPS=$OPS,issue,crl,ocsp; else echo "certval has no ca command: issue, crl and ocsp left out"; fi
    if [ "$HAS_REQ" = 1 ]; then OPS=$OPS,req; else echo "certval has no req command: req left out"; fi
    if [ "$HAS_TS" = 1 ]; then OPS=$OPS,ts; else echo "certval has no ts command: ts left out"; fi
    if [ "$HAS_TLS" = 1 ]; then OPS=$OPS,tls; else echo "certval has no tls server command: tls left out"; fi
    if [ "$HAS_P12" = 1 ]; then OPS=$OPS,pkcs12; else echo "certval has no pkcs12 command: pkcs12 left out"; fi
fi
case ",$OPS," in
    *,issue,*|*,crl,*|*,ocsp,*) [ "$HAS_CA" = 1 ] || { echo "$CERTVAL has no ca command for issue, crl or ocsp" >&2; exit 2; } ;;
esac
case ",$OPS," in
    *,req,*) [ "$HAS_REQ" = 1 ] || { echo "$CERTVAL has no req command" >&2; exit 2; } ;;
esac
case ",$OPS," in
    *,ts,*) [ "$HAS_TS" = 1 ] || { echo "$CERTVAL has no ts command" >&2; exit 2; } ;;
esac
case ",$OPS," in
    *,tls,*) [ "$HAS_TLS" = 1 ] || { echo "$CERTVAL has no tls server command" >&2; exit 2; } ;;
esac
case ",$OPS," in
    *,pkcs12,*) [ "$HAS_P12" = 1 ] || { echo "$CERTVAL has no pkcs12 command" >&2; exit 2; } ;;
esac

wanted() { case ",$OPS," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }

# contains TEXT PATTERN: whether TEXT holds PATTERN, matched in the shell. Not `printf | grep -q`:
# grep -q exits at the first match, and under pipefail the writer's SIGPIPE, which a text larger
# than the pipe buffer (an ML-DSA-87 response's dump) can get, fails the pipeline as a non-match.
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
printf 'certval openssl-interop, a message longer than one AES block so that padding is exercised\n' > "$MSG"

echo "making the test PKI in $PKI"
ossl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt \
    -subj "/CN=certval openssl-interop CA" -days 2 \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign,cRLSign 2>/dev/null
printf 'basicConstraints=CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$PKI/ee.ext"

RSA_KEYS="rsa2048 rsa3072"
EC_KEYS="p256 p384 p521"
KEM_KEYS=""
DSA_KEYS=""
[ "$PQ_KEM" = 1 ] && KEM_KEYS="mlkem512 mlkem768 mlkem1024"
[ "$PQ_SIG" = 1 ] && DSA_KEYS="mldsa44 mldsa65 mldsa87"

genkey() {
    case $1 in
        rsa2048) ossl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1.key" ;;
        rsa3072) ossl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$1.key" ;;
        p256) ossl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key" ;;
        p384) ossl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$1.key" ;;
        p521) ossl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out "$1.key" ;;
        mlkem512) ossl genpkey -algorithm ML-KEM-512 -out "$1.key" ;;
        mlkem768) ossl genpkey -algorithm ML-KEM-768 -out "$1.key" ;;
        mlkem1024) ossl genpkey -algorithm ML-KEM-1024 -out "$1.key" ;;
        mldsa44) ossl genpkey -algorithm ML-DSA-44 -out "$1.key" ;;
        mldsa65) ossl genpkey -algorithm ML-DSA-65 -out "$1.key" ;;
        mldsa87) ossl genpkey -algorithm ML-DSA-87 -out "$1.key" ;;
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

# Each RSA, EC and ML-DSA key is also a CA, its certificate issued by the test CA, for issue, crl
# and ocsp; and the P-256 CA delegates OCSP to a responder of its own.
CA_KEYS="$RSA_KEYS $EC_KEYS $DSA_KEYS"
if wanted issue || wanted crl || wanted ocsp; then
    printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$PKI/ca.ext"
    for k in $CA_KEYS; do
        ossl req -new -key "$k.key" -subj "/CN=ca-$k" -out "ca-$k.csr"
        ossl x509 -req -in "ca-$k.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
            -extfile ca.ext -out "ca-$k.crt" 2>/dev/null
    done
    printf 'keyUsage=critical,digitalSignature\nextendedKeyUsage=OCSPSigning\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$PKI/responder.ext"
    ossl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out responder.key 2>/dev/null
    ossl req -new -key responder.key -subj "/CN=ocsp responder for ca-p256" -out responder.csr
    ossl x509 -req -in responder.csr -CA ca-p256.crt -CAkey p256.key -CAcreateserial -days 2 \
        -extfile responder.ext -out responder.crt 2>/dev/null
fi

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
S_SERVER_PID=""
stop_s_server() {
    [ -n "$S_SERVER_PID" ] || return 0
    kill "$S_SERVER_PID" 2>/dev/null || true
    wait "$S_SERVER_PID" 2>/dev/null || true
    S_SERVER_PID=""
}
cleanup_token() {
    local id
    logcase "removing the keys from the token"
    for id in $TOKEN_IDS; do
        p11tool --delete-object --type privkey --id "$id" >/dev/null 2>&1 || true
        p11tool --delete-object --type cert --id "$id" >/dev/null 2>&1 || true
    done
}
cleanup() {
    stop_s_server
    [ -z "$TOKEN_IDS" ] || cleanup_token
}
trap cleanup EXIT
case " $BACKENDS " in
    *" pkcs11 "*)
        [ -n "$PKCS11_PIN" ] || { echo "pkcs11 needs --pkcs11-pin (or CERTVAL_PKCS11_USER_PIN)" >&2; exit 2; }
        P11_ARGS=(--pkcs11-module "$PKCS11_MODULE" --pkcs11-pin "$PKCS11_PIN")
        [ -z "$PKCS11_TOKEN" ] || P11_ARGS+=(--pkcs11-token "$PKCS11_TOKEN")
        if command -v pkcs11-tool >/dev/null; then
            logcase "keys on the token"
            run_id=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
            n=0
            for k in $RSA_KEYS $EC_KEYS $KEM_KEYS $DSA_KEYS; do
                n=$((n + 1))
                id=$run_id$(printf '%02x' "$n")
                ossl pkcs8 -topk8 -nocrypt -in "$k.key" -outform DER -out "$k.p8"
                ossl x509 -in "$k.crt" -outform DER -out "$k.der"
                if put_private_key "$k" "$id" "certval-interop-$k" \
                        --usage-sign --usage-decrypt --usage-derive >/dev/null 2>&1; then
                    TOKEN_IDS="$TOKEN_IDS $id"
                    if p11tool --write-object "$PKI/$k.der" --type cert --id "$id" --label "certval-interop-$k" >/dev/null 2>&1; then
                        ON_TOKEN="$ON_TOKEN$k "
                    fi
                fi
            done
            if wanted issue || wanted crl || wanted ocsp; then
                for k in $CA_KEYS; do
                    n=$((n + 1))
                    id=$run_id$(printf '%02x' "$n")
                    ossl x509 -in "ca-$k.crt" -outform DER -out "ca-$k.der"
                    if p11tool --write-object "$PKI/$k.p8" --type privkey --id "$id" --label "certval-interop-ca-$k" \
                            --usage-sign >/dev/null 2>&1; then
                        TOKEN_IDS="$TOKEN_IDS $id"
                        if p11tool --write-object "$PKI/ca-$k.der" --type cert --id "$id" --label "certval-interop-ca-$k" >/dev/null 2>&1; then
                            ON_TOKEN="${ON_TOKEN}ca-$k "
                        fi
                    fi
                done
            fi
            echo "keys on the token: ${ON_TOKEN# }"
        else
            echo "pkcs11-tool not found: pkcs11 decrypts and signs with no key (n/a)"
        fi ;;
esac

# ---- running certval and recording what happened

CV_OUT=$WORK/certval.out
CV_ERR=$WORK/certval.err
CONTENT=$WORK/content.out

# The arguments that name the key for OP (decrypt or sign) with backend B: the files, or for
# pkcs11 the key on the token. Sets KEY_ARGS; returns 1 when B has no key for it.
key_args() {
    local op=$1 key=$2 b=$3
    KEY_ARGS=()
    if [ "$b" = pkcs11 ]; then
        case $ON_TOKEN in *" $key "*) ;; *) return 1 ;; esac
        [ "$op" = sign ] && KEY_ARGS=(--cert "$PKI/$key.crt")
        [ "$op" = ca ] && KEY_ARGS=(--cert "$PKI/$key.crt")
        return 0
    fi
    case $op:$key in
        ca:ca-*) KEY_ARGS=(--cert "$PKI/$key.crt" --key "$PKI/${key#ca-}.key") ;;
        *) KEY_ARGS=(--cert "$PKI/$key.crt" --key "$PKI/$key.key") ;;
    esac
}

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

# attempt BACKEND EXPECT CHECK ARGS...: runs certval ARGS with --crypto BACKEND, with --only and
# then without it if that fails, runs CHECK (a function) on success, and records the outcome.
# EXPECT is ok, or unsupported for a case certval does not support under any choice.
attempt() {
    local b=$1 expect=$2 check=$3
    shift 3
    local cargs=(--crypto "$b")
    [ "$b" != pkcs11 ] || cargs+=("${P11_ARGS[@]}")
    local only_err outcome
    if cv "$@" "${cargs[@]}" --only; then
        if [ "$expect" = unsupported ]; then
            outcome=DIFFER; note "$b" "$outcome" "expected unsupported, but certval succeeded: $LAST_CMD"
        elif $check; then
            outcome=ok
        else
            outcome=DIFFER; note "$b" "$outcome" "$LAST_CMD"$'\n'"$CHECK_MSG"
        fi
        record "$b" "$outcome"; return
    fi
    only_err=$(cat "$CV_ERR")
    # ts verify reports a timestamp that did not verify on stdout, with nothing on stderr.
    [ -n "$only_err" ] || only_err=$(cat "$CV_OUT")
    if [ "$expect" = unsupported ]; then
        record "$b" unsupported; return
    fi
    if [ "$b" != software ] && cv "$@" "${cargs[@]}"; then
        if $check; then
            outcome=sw; note "$b" "$outcome" "with --only: $only_err"
        else
            outcome=DIFFER; note "$b" "$outcome" "$LAST_CMD"$'\n'"$CHECK_MSG"
        fi
    elif contains "$only_err" 'not performed by this implementation'; then
        outcome=no; note "$b" "$outcome" "$LAST_CMD"$'\n'"$only_err"
    else
        outcome=FAIL; note "$b" "$outcome" "$LAST_CMD"$'\n'"with --only: $only_err"$'\n'"without: $(cat "$CV_ERR")$([ -s "$CV_ERR" ] || cat "$CV_OUT")"
    fi
    record "$b" "$outcome"
}

# The openssl side of a case could not be made: every backend's cell says so.
openssl_cannot() {
    local b
    for b in $BACKENDS; do record "$b" OSSL; done
    note "-" OSSL "$1"
}

# ---- checks, run after certval succeeds; each sets CHECK_MSG when it fails

CHECK_MSG=
content_matches() {
    if cmp -s "$CONTENT" "$MSG"; then return 0; fi
    CHECK_MSG="the decrypted content differs from the message"; return 1
}
RECIPS=""
openssl_decrypts() {
    local k out
    for k in $RECIPS; do
        if ! out=$(ossl cms -decrypt -binary -inform DER -in "$WORK/msg.der" -recip "$k.crt" -inkey "$k.key" 2>&1); then
            CHECK_MSG="openssl cms -decrypt as $k: $out"; return 1
        fi
        if [ "$out" != "$(cat "$MSG")" ]; then
            CHECK_MSG="openssl decrypted as $k to different content"; return 1
        fi
    done
}
VERIFY_EXTRA=()
openssl_verifies() {
    local out
    if ! out=$(ossl cms -verify -binary ${VERIFY_EXTRA[@]+"${VERIFY_EXTRA[@]}"} -in "$WORK/signed" -CAfile ca.crt -purpose any 2>&1 >"$WORK/verified.out"); then
        CHECK_MSG="openssl cms -verify: $out"; return 1
    fi
    if ! cmp -s "$WORK/verified.out" "$MSG"; then
        CHECK_MSG="openssl verified different content"; return 1
    fi
}
certval_validates() {
    if ! grep -q 'signature verified, certificate validated' "$CV_OUT"; then
        CHECK_MSG="certval: $(cat "$CV_OUT")"; return 1
    fi
    content_matches
}

# ---- decrypt: openssl encrypts, certval decrypts

# decrypt_case CASE RECIPIENTS DECRYPT_AS EXPECT CIPHER RSA_KEYOPTS EC_KEYOPTS: the keyopts are
# space-separated strings given after each RSA or EC -recip, since openssl applies -keyopt to the
# recipient before it.
decrypt_case() {
    CASE=$1; local recips=$2 as=$3 expect=$4 cipher=$5 rsa_opts=$6 ec_opts=$7
    logcase "$OP  $CASE"
    local r rargs=()
    for r in $recips; do
        rargs+=(-recip "$r.crt")
        # shellcheck disable=SC2206
        case $r in
            rsa*) rargs+=($rsa_opts) ;;
            p*) rargs+=($ec_opts) ;;
        esac
    done
    local err
    if ! err=$(ossl cms -encrypt -binary "-$cipher" -in "$MSG" -outform DER -out "$WORK/msg.der" "${rargs[@]}" 2>&1); then
        openssl_cannot "openssl cms -encrypt -$cipher ${rargs[*]}: $err"; return
    fi
    local b
    for b in $BACKENDS; do
        if ! key_args decrypt "$as" "$b"; then record "$b" n/a; continue; fi
        attempt "$b" "$expect" content_matches cms decrypt --in "$WORK/msg.der" --out "$CONTENT" ${KEY_ARGS[@]+"${KEY_ARGS[@]}"}
    done
}

oaep_keyopts() {
    case $1 in
        pkcs1v15) ;;
        oaep-sha1) echo "-keyopt rsa_padding_mode:oaep" ;;
        oaep-*) local h=${1#oaep-}; echo "-keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:$h -keyopt rsa_mgf1_md:$h" ;;
    esac
}

if wanted decrypt; then
    OP=decrypt
    echo "== decrypt (openssl encrypts, certval decrypts)"
    for k in $RSA_KEYS; do
        for kt in pkcs1v15 oaep-sha1 oaep-sha256 oaep-sha384 oaep-sha512; do
            decrypt_case "$k $kt aes-256-cbc" "$k" "$k" ok aes-256-cbc "$(oaep_keyopts $kt)" ""
        done
    done
    for c in aes-128-cbc aes-192-cbc aes-128-gcm aes-192-gcm aes-256-gcm; do
        decrypt_case "rsa2048 oaep-sha256 $c" rsa2048 rsa2048 ok "$c" "$(oaep_keyopts oaep-sha256)" ""
    done
    for k in $EC_KEYS; do
        for h in sha256 sha384 sha512; do
            for c in aes-128-cbc aes-256-gcm; do
                decrypt_case "$k ecdh-$h $c" "$k" "$k" ok "$c" "" "-keyopt ecdh_kdf_md:$h"
            done
        done
        for h in sha256 sha384 sha512; do
            decrypt_case "$k ecdh-cofactor-$h aes-256-cbc" "$k" "$k" ok aes-256-cbc "" \
                "-keyopt ecdh_kdf_md:$h -keyopt ecdh_cofactor_mode:1"
        done
    done
    decrypt_case "p256 ecdh-sha1 (openssl's default) aes-256-cbc" p256 p256 unsupported aes-256-cbc "" ""
    for k in $KEM_KEYS; do
        for c in aes-256-cbc aes-256-gcm; do
            decrypt_case "$k $c" "$k" "$k" ok "$c" "" ""
        done
    done
    multi="rsa2048 p256"; [ -z "$KEM_KEYS" ] || multi="$multi mlkem768"
    for k in $multi; do
        decrypt_case "to {$multi} as $k, aes-256-gcm" "$multi" "$k" ok aes-256-gcm \
            "$(oaep_keyopts oaep-sha256)" "-keyopt ecdh_kdf_md:sha256"
    done
fi

# ---- encrypt: certval encrypts, openssl decrypts

# encrypt_case CASE RECIPIENTS CERTVAL_ARGS...
encrypt_case() {
    CASE=$1; RECIPS=$2
    logcase "$OP  $CASE"
    shift 2
    local r rargs=() b
    for r in $RECIPS; do rargs+=(--recip "$PKI/$r.crt"); done
    for b in $BACKENDS; do
        attempt "$b" ok openssl_decrypts cms encrypt --in "$MSG" --out "$WORK/msg.der" "${rargs[@]}" "$@"
    done
}

if wanted encrypt; then
    OP=encrypt
    echo "== encrypt (certval encrypts, openssl decrypts)"
    for k in $RSA_KEYS; do
        for kt in pkcs1v15 oaep-sha1 oaep-sha256 oaep-sha384 oaep-sha512; do
            encrypt_case "$k $kt aes256-cbc" "$k" --key-transport "$kt" --content aes256-cbc
        done
    done
    for c in aes128-cbc aes192-cbc aes128-gcm aes192-gcm aes256-gcm; do
        encrypt_case "rsa2048 oaep-sha256 $c" rsa2048 --key-transport oaep-sha256 --content "$c"
    done
    for k in $EC_KEYS; do
        for h in sha256 sha384 sha512; do
            for c in aes128-cbc aes256-gcm; do
                encrypt_case "$k ecdh-$h aes256-wrap $c" "$k" --kdf "$h" --wrap aes256 --content "$c"
            done
        done
    done
    for w in aes128 aes192; do
        encrypt_case "p256 ecdh-sha256 $w-wrap aes256-cbc" p256 --kdf sha256 --wrap "$w" --content aes256-cbc
    done
    encrypt_case "p256 ecdh-sha256 with ukm aes256-cbc" p256 --kdf sha256 --ukm 00112233445566778899aabbccddeeff --content aes256-cbc
    for k in $KEM_KEYS; do
        for h in sha256 sha384 sha512; do
            encrypt_case "$k hkdf-$h aes256-wrap aes256-gcm" "$k" --kdf "$h" --wrap aes256 --content aes256-gcm
        done
        encrypt_case "$k hkdf-sha256 aes128-wrap aes128-cbc" "$k" --kdf sha256 --wrap aes128 --content aes128-cbc
    done
    [ -z "$KEM_KEYS" ] || encrypt_case "mlkem768 with ukm aes256-gcm" mlkem768 --ukm 00112233445566778899aabbccddeeff --content aes256-gcm
    multi="rsa2048 p256"; [ -z "$KEM_KEYS" ] || multi="$multi mlkem768"
    for c in aes256-cbc aes256-gcm; do
        encrypt_case "to {$multi} $c" "$multi" --content "$c"
    done
fi

# ---- sign: certval signs, openssl verifies

# sign_case CASE KEY CERTVAL_ARGS...; VERIFY_EXTRA holds openssl's extra verify arguments.
sign_case() {
    CASE=$1; local key=$2
    logcase "$OP  $CASE"
    shift 2
    local b
    for b in $BACKENDS; do
        if ! key_args sign "$key" "$b"; then record "$b" n/a; continue; fi
        attempt "$b" ok openssl_verifies cms sign --in "$MSG" --out "$WORK/signed" ${KEY_ARGS[@]+"${KEY_ARGS[@]}"} "$@"
    done
    VERIFY_EXTRA=()
}

if wanted sign; then
    OP=sign
    echo "== sign (certval signs, openssl verifies)"
    for k in $RSA_KEYS; do
        for d in sha256 sha384 sha512; do
            VERIFY_EXTRA=(-inform DER); sign_case "$k pkcs1v15 $d" "$k" --digest "$d"
            VERIFY_EXTRA=(-inform DER); sign_case "$k pss $d" "$k" --digest "$d" --pss
        done
    done
    for k in $EC_KEYS; do
        for d in sha256 sha384 sha512; do
            VERIFY_EXTRA=(-inform DER); sign_case "$k ecdsa $d" "$k" --digest "$d"
        done
    done
    for k in $DSA_KEYS; do
        VERIFY_EXTRA=(-inform DER); sign_case "$k sha512" "$k" --digest sha512
    done
    VERIFY_EXTRA=(-inform DER -content "$MSG"); sign_case "p256 detached" p256 --detached
    VERIFY_EXTRA=(-inform PEM); sign_case "p256 PEM" p256 --outform pem
    VERIFY_EXTRA=(-inform DER -certfile p256.crt); sign_case "p256 without the signer's certificate" p256 --include none
    VERIFY_EXTRA=(-inform DER); sign_case "p256 without ESSCertIDv2" p256 --no-ess-cert-id
fi

# ---- verify: openssl signs, certval verifies and validates

# verify_case CASE KEY CERTVAL_EXTRA OPENSSL_ARGS...; CERTVAL_EXTRA is a space-separated string.
verify_case() {
    CASE=$1; local key=$2 extra=$3
    logcase "$OP  $CASE"
    shift 3
    local err b
    if ! err=$(ossl cms -sign -binary -in "$MSG" -signer "$key.crt" -inkey "$key.key" -out "$WORK/signed" "$@" 2>&1); then
        openssl_cannot "openssl cms -sign $*: $err"; return
    fi
    for b in $BACKENDS; do
        # shellcheck disable=SC2086
        attempt "$b" ok certval_validates cms verify --in "$WORK/signed" --anchor "$PKI/ca.crt" --out "$CONTENT" $extra
    done
}

if wanted verify; then
    OP=verify
    echo "== verify (openssl signs, certval verifies and validates)"
    for k in $RSA_KEYS; do
        for d in sha256 sha384 sha512; do
            verify_case "$k pkcs1v15 $d" "$k" "" -nodetach -outform DER -md "$d"
            verify_case "$k pss $d" "$k" "" -nodetach -outform DER -md "$d" \
                -keyopt rsa_padding_mode:pss -keyopt rsa_pss_saltlen:digest
        done
    done
    verify_case "rsa2048 pss sha256, maximal salt" rsa2048 "" -nodetach -outform DER -md sha256 \
        -keyopt rsa_padding_mode:pss -keyopt rsa_pss_saltlen:max
    for k in $EC_KEYS; do
        for d in sha256 sha384 sha512; do
            verify_case "$k ecdsa $d" "$k" "" -nodetach -outform DER -md "$d"
        done
    done
    for k in $DSA_KEYS; do
        verify_case "$k sha512" "$k" "" -nodetach -outform DER -md sha512
    done
    verify_case "p256 detached" p256 "--content $MSG" -outform DER -md sha256
    verify_case "p256 without signed attributes" p256 "" -nodetach -outform DER -md sha256 -noattr
    verify_case "p256 PEM" p256 "" -nodetach -outform PEM -md sha256
fi

# ---- issue: certval ca issue, openssl verifies

# The digest each CA key signs with: the curve's own hash for ECDSA, which some implementations
# require, SHA-512 for ML-DSA (RFC 9882), SHA-256 otherwise.
ca_digest() {
    case $1 in
        p384) echo sha384 ;;
        p521|mldsa*) echo sha512 ;;
        *) echo sha256 ;;
    esac
}

ISSUER=
openssl_verifies_cert() {
    local out
    if ! out=$(ossl verify -CAfile ca.crt -untrusted "$ISSUER" "$WORK/issued.crt" 2>&1); then
        CHECK_MSG="openssl verify: $out"; return 1
    fi
}

# issue_case CASE CA_KEY CERTVAL_ARGS...
issue_case() {
    CASE=$1; local key=$2
    logcase "$OP  $CASE"
    shift 2
    ISSUER=ca-$key.crt
    local b
    for b in $BACKENDS; do
        if ! key_args ca "ca-$key" "$b"; then record "$b" n/a; continue; fi
        attempt "$b" ok openssl_verifies_cert ca issue --out "$WORK/issued.crt" --outform pem --days 1 \
            ${KEY_ARGS[@]+"${KEY_ARGS[@]}"} "$@"
    done
}

if wanted issue; then
    OP=issue
    echo "== issue (certval ca issue, openssl verifies)"
    for k in $CA_KEYS; do
        issue_case "ca-$k issues p256 $(ca_digest "$k")" "$k" --csr p256.csr --digest "$(ca_digest "$k")" \
            --key-usage digital-signature --eku email-protection --san-email p256@example.com
    done
    for k in $RSA_KEYS; do
        issue_case "ca-$k issues p256 pss sha256" "$k" --csr p256.csr --digest sha256 --pss
    done
    issue_case "ca-p256 issues a sub-CA" p256 --csr rsa2048.csr --ca --path-len 0
    [ -z "$KEM_KEYS" ] || issue_case "ca-p256 issues mlkem768 from its public key" p256 \
        --public-key mlkem768.pub --subject CN=mlkem768 --key-usage key-encipherment
fi

# ---- crl: certval ca crl, openssl verifies

CRL_SERIAL=0123456789ABCDEF
openssl_verifies_crl() {
    local out
    if ! out=$(ossl crl -inform DER -in "$WORK/ca.crl" -noout -verify -CAfile "$ISSUER" 2>&1); then
        CHECK_MSG="openssl crl -verify: $out"; return 1
    fi
    if ! out=$(ossl crl -inform DER -in "$WORK/ca.crl" -noout -text 2>&1) || ! contains "$out" "Serial Number: $CRL_SERIAL"; then
        CHECK_MSG="the CRL does not list $CRL_SERIAL"; return 1
    fi
}

if wanted crl; then
    OP=crl
    echo "== crl (certval ca crl, openssl verifies)"
    for k in $CA_KEYS; do
        CASE="ca-$k $(ca_digest "$k")"; ISSUER=ca-$k.crt
        logcase "$OP  $CASE"
        for b in $BACKENDS; do
            if ! key_args ca "ca-$k" "$b"; then record "$b" n/a; continue; fi
            attempt "$b" ok openssl_verifies_crl ca crl --out "$WORK/ca.crl" --crl-number 1 \
                --revoke "$CRL_SERIAL" --digest "$(ca_digest "$k")" ${KEY_ARGS[@]+"${KEY_ARGS[@]}"}
        done
    done
fi

# ---- ocsp: certval ca ocsp answers an openssl request, openssl verifies the response

openssl_verifies_ocsp() {
    local out
    # With -reqin and no -cert, openssl checks the response against the saved request, its nonce
    # included. The CA is an intermediate under ca.crt, which a delegated responder's certificate
    # chains through, so it is given with -verify_other.
    if ! out=$(ossl ocsp -reqin "$WORK/ocsp.req" -respin "$WORK/ocsp.resp" -CAfile ca.crt \
            -verify_other "$ISSUER" -resp_text 2>&1); then
        CHECK_MSG="openssl ocsp: $out"; return 1
    fi
    if ! contains "$out" 'Response verify OK'; then
        CHECK_MSG="openssl ocsp: $out"; return 1
    fi
    if ! contains "$out" 'Cert Status: revoked'; then
        CHECK_MSG="openssl ocsp: the status is not revoked: $out"; return 1
    fi
}

# ocsp_case CASE CA_KEY RESPONDER: RESPONDER is ca-KEY, or responder for the delegated one.
ocsp_case() {
    CASE=$1; local key=$2 responder=$3 err b
    ISSUER=ca-$key.crt
    logcase "$OP  $CASE"
    if ! err=$(ossl ocsp -issuer "ca-$key.crt" -serial "0x$CRL_SERIAL" -reqout "$WORK/ocsp.req" 2>&1); then
        openssl_cannot "openssl ocsp -reqout: $err"; return
    fi
    for b in $BACKENDS; do
        if [ "$responder" = responder ]; then
            [ "$b" != pkcs11 ] || { record "$b" n/a; continue; }
            KEY_ARGS=(--cert "$PKI/responder.crt" --key "$PKI/responder.key")
        elif ! key_args ca "ca-$key" "$b"; then
            record "$b" n/a; continue
        fi
        attempt "$b" ok openssl_verifies_ocsp ca ocsp --request "$WORK/ocsp.req" --issuer "ca-$key.crt" \
            --revoke "$CRL_SERIAL" --out "$WORK/ocsp.resp" --digest "$(ca_digest "$key")" \
            ${KEY_ARGS[@]+"${KEY_ARGS[@]}"}
    done
}

if wanted ocsp; then
    OP=ocsp
    echo "== ocsp (certval ca ocsp answers, openssl verifies)"
    for k in $CA_KEYS; do
        ocsp_case "ca-$k $(ca_digest "$k")" "$k" "ca-$k"
    done
    ocsp_case "delegated responder of ca-p256" p256 responder
fi

# ---- req: certval req signs a request or a self-signed certificate, openssl verifies

openssl_verifies_request() {
    local out
    if ! out=$(ossl req -in "$WORK/req.csr" -noout -verify 2>&1); then
        CHECK_MSG="openssl req -verify: $out"; return 1
    fi
}
openssl_verifies_self_signed() {
    local out
    if ! out=$(ossl verify -CAfile "$WORK/self.crt" "$WORK/self.crt" 2>&1); then
        CHECK_MSG="openssl verify: $out"; return 1
    fi
}

# req_case CASE KEY CHECK OUT CERTVAL_ARGS...: req with KEY's PKCS #8 file, writing OUT.
req_case() {
    CASE=$1; local key=$2 check=$3 out=$4 b
    logcase "$OP  $CASE"
    shift 4
    for b in $BACKENDS; do
        # req takes a key file into the implementation; a token's keys are not files.
        if [ "$b" = pkcs11 ]; then record "$b" n/a; continue; fi
        attempt "$b" ok "$check" req --key "$PKI/$key.key" --subject "CN=certval req $key" \
            --out "$WORK/$out" --outform pem "$@"
    done
}

if wanted req; then
    OP=req
    echo "== req (certval req signs, openssl verifies)"
    for k in $CA_KEYS; do
        d=$(ca_digest "$k")
        req_case "$k request $d" "$k" openssl_verifies_request req.csr --digest "$d" \
            --san-email "$k@example.com"
        req_case "$k self-signed $d" "$k" openssl_verifies_self_signed self.crt --digest "$d" \
            --x509 --ca --days 1
    done
    for k in $RSA_KEYS; do
        req_case "$k request pss sha256" "$k" openssl_verifies_request req.csr --digest sha256 --pss
    done
fi

# ---- ts: openssl requests and answers as the authority, certval verifies, openssl agrees

# openssl's authority: a section per ESSCertID algorithm. Each response is answered under the
# default policy unless the request names the other one.
TS_POLICY=1.3.6.1.4.1.37623.99.1
TS_OTHER_POLICY=1.3.6.1.4.1.37623.99.2
ts_config() {
    printf '[tsa]\ndefault_tsa = ess_v2\n'
    local section alg
    for section in ess_v2:sha256 ess_v1:sha1; do
        alg=${section#*:}
        printf '[%s]\nserial = %s\ncrypto_device = builtin\nsigner_digest = sha256\n' "${section%%:*}" "$(windows_path "$PKI/tsa.serial")"
        printf 'default_policy = %s\nother_policies = %s\ndigests = sha256, sha384, sha512\n' "$TS_POLICY" "$TS_OTHER_POLICY"
        printf 'accuracy = secs:1\nordering = no\ntsa_name = yes\ness_cert_id_chain = no\ness_cert_id_alg = %s\n' "$alg"
    done
}

# certval_ts_verified: certval said Verified, and openssl ts -verify, given TS_OSSL_ARGS (what the
# response is checked over), agrees.
TS_OSSL_ARGS=()
certval_ts_verified() {
    local out
    if ! grep -qx 'Verified' "$CV_OUT"; then
        CHECK_MSG="certval: $(cat "$CV_OUT")"; return 1
    fi
    if ! out=$(ossl ts -verify -in "$WORK/ts.tsr" "${TS_OSSL_ARGS[@]}" -CAfile ca.crt -untrusted "$TSA_CERT" 2>&1); then
        CHECK_MSG="openssl ts -verify: $out"; return 1
    fi
    if ! contains "$out" 'Verification: OK'; then
        CHECK_MSG="openssl ts -verify: $out"; return 1
    fi
}

# ts_case CASE TSA_KEY QUERY_ARGS REPLY_ARGS CERTVAL_ARGS: QUERY_ARGS, REPLY_ARGS and CERTVAL_ARGS
# are space-separated strings; CERTVAL_ARGS names what certval checks the response over, with
# @tsr, @tsq and @digest standing for the response, the request and the message's digest under
# QUERY_ARGS's algorithm. TS_OSSL_ARGS says the same to openssl.
ts_case() {
    CASE=$1; local key=$2 qargs=$3 rargs=$4 cargs=$5 err b d=sha256 a
    TSA_CERT=tsa-$key.crt
    logcase "$OP  $CASE"
    case " $qargs " in *" -sha384 "*) d=sha384 ;; *" -sha512 "*) d=sha512 ;; esac
    # shellcheck disable=SC2086
    if ! err=$(ossl ts -query -data "$MSG" $qargs -out "$WORK/ts.tsq" 2>&1); then
        openssl_cannot "openssl ts -query $qargs: $err"; return
    fi
    # shellcheck disable=SC2086
    if ! err=$(ossl ts -reply -config "$(windows_path "$PKI/ts.cnf")" -queryfile "$WORK/ts.tsq" \
            -inkey "$key.key" -signer "$TSA_CERT" $rargs -out "$WORK/ts.tsr" 2>&1); then
        openssl_cannot "openssl ts -reply $rargs: $err"; return
    fi
    local digest i
    digest=$(ossl dgst "-$d" -r "$MSG" | cut -d' ' -f1)
    # openssl's -digest takes the digest too.
    for i in "${!TS_OSSL_ARGS[@]}"; do
        [ "${TS_OSSL_ARGS[$i]}" != @digest ] || TS_OSSL_ARGS[$i]=$digest
    done
    case " $cargs " in
        *" @tok "*)
            if ! err=$(ossl ts -reply -in "$WORK/ts.tsr" -token_out -out "$WORK/ts.tok" 2>&1); then
                openssl_cannot "openssl ts -reply -token_out: $err"; return
            fi ;;
    esac
    local args=()
    for a in $cargs; do
        case $a in
            @tsr) args+=("$WORK/ts.tsr") ;;
            @tsq) args+=("$WORK/ts.tsq") ;;
            @tok) args+=("$WORK/ts.tok") ;;
            @digest) args+=("$digest") ;;
            *) args+=("$a") ;;
        esac
    done
    for b in $BACKENDS; do
        # certval holds no key here: a token's signature is verified with its certificate's key.
        [ "$b" != pkcs11 ] || { record "$b" n/a; continue; }
        attempt "$b" ok certval_ts_verified ts verify "${args[@]}" --anchor "$PKI/ca.crt"
    done
}

# certval_query_answered: certval ts query wrote WORK/ts.tsq; openssl answers it as the p256
# authority, and openssl ts -verify and certval ts verify (with TS_CHAIN, for a token without the
# authority's certificate) both accept the response.
TS_CHAIN=()
certval_query_answered() {
    local out
    if ! out=$(ossl ts -reply -config "$(windows_path "$PKI/ts.cnf")" -queryfile "$WORK/ts.tsq" \
            -inkey p256.key -signer tsa-p256.crt -out "$WORK/ts.tsr" 2>&1); then
        CHECK_MSG="openssl ts -reply: $out"; return 1
    fi
    if ! out=$(ossl ts -verify -queryfile "$WORK/ts.tsq" -in "$WORK/ts.tsr" -CAfile ca.crt \
            -untrusted tsa-p256.crt 2>&1) || ! contains "$out" 'Verification: OK'; then
        CHECK_MSG="openssl ts -verify: $out"; return 1
    fi
    if ! out=$(certval ts verify --in "$WORK/ts.tsr" --query "$WORK/ts.tsq" --anchor "$PKI/ca.crt" \
            ${TS_CHAIN[@]+"${TS_CHAIN[@]}"} 2>&1) || ! contains "$out" 'Verified'; then
        CHECK_MSG="certval ts verify: $out"; return 1
    fi
}

# ts_query_case CASE CERTVAL_ARGS...: certval ts query makes the request under each choice.
ts_query_case() {
    CASE=$1; shift
    local b
    logcase "$OP  $CASE"
    for b in $BACKENDS; do
        # Hashing a file needs no key, so there is none on a token to use.
        [ "$b" != pkcs11 ] || { record "$b" n/a; continue; }
        attempt "$b" ok certval_query_answered ts query --in "$MSG" --out "$WORK/ts.tsq" "$@"
    done
}

TS_KEYS="$RSA_KEYS $EC_KEYS"
if wanted ts; then
    OP=ts
    echo "== ts (openssl requests and answers, certval verifies, openssl agrees)"
    ts_config > "$PKI/ts.cnf"
    echo 01 > "$PKI/tsa.serial"
    printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$PKI/tsa.ext"
    for k in $TS_KEYS; do
        ossl req -new -key "$k.key" -subj "/CN=tsa-$k" -out "tsa-$k.csr"
        ossl x509 -req -in "tsa-$k.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
            -extfile tsa.ext -out "tsa-$k.crt" 2>/dev/null
    done
    for k in $TS_KEYS; do
        for d in sha256 sha384 sha512; do
            TS_OSSL_ARGS=(-queryfile "$WORK/ts.tsq")
            ts_case "$k $d, as the answer to the request" "$k" "-$d -cert" "" "--in @tsr --query @tsq"
        done
    done
    TS_OSSL_ARGS=(-data "$MSG")
    ts_case "p256, over the message" p256 "-sha256 -cert" "" "--in @tsr --data $MSG"
    TS_OSSL_ARGS=(-digest @digest)
    ts_case "p384 sha384, over the digest" p384 "-sha384 -cert" "" "--in @tsr --digest @digest"
    TS_OSSL_ARGS=(-queryfile "$WORK/ts.tsq")
    ts_case "p256, ESSCertID v1 (SHA-1)" p256 "-sha256 -cert" "-section ess_v1" "--in @tsr --query @tsq"
    ts_case "rsa2048, a requested policy" rsa2048 "-sha256 -cert -tspolicy $TS_OTHER_POLICY" "" "--in @tsr --query @tsq"
    ts_case "p256, no nonce" p256 "-sha256 -cert -no_nonce" "" "--in @tsr --query @tsq"
    ts_case "p256, no certificate in the token (given with --chain)" p256 "-sha256" "" \
        "--in @tsr --query @tsq --chain $PKI/tsa-p256.crt"
    TS_OSSL_ARGS=(-data "$MSG")
    ts_case "rsa2048, the token alone, over the message" rsa2048 "-sha256 -cert" "" "--in @tok --data $MSG"
    for d in sha256 sha384 sha512; do
        ts_query_case "certval asks, $d" --hash "$d"
    done
    ts_query_case "certval asks, a policy" --policy "$TS_OTHER_POLICY"
    ts_query_case "certval asks, no nonce" --no-nonce
    TS_CHAIN=(--chain "$PKI/tsa-p256.crt")
    ts_query_case "certval asks, no certReq" --no-cert-req
    TS_CHAIN=()
fi

# ---- tls: certval tls server judges the client certificate openssl s_client presents

S_CLIENT_OUT=$WORK/s_client.out
TLS_DONE=$WORK/tls.done
TLS_SERVER_ARGS=()

# tls_client KEY: waits for certval tls server to print the port it took, then connects to it with
# openssl s_client, presenting KEY's certificate, or none when KEY is empty. Runs in the
# background, beside the server, and gives up when the server has gone (TLS_DONE) without
# listening.
tls_client() {
    local key=$1 port="" i args=()
    [ -z "$key" ] || args=(-cert "$key.crt" -key "$key.key")
    for i in $(seq 1 150); do
        port=$(sed -n 's/^listening on 127\.0\.0\.1:\([0-9]*\).*/\1/p' "$CV_OUT")
        [ -z "$port" ] || break
        [ ! -e "$TLS_DONE" ] || return 0
        sleep 0.1
    done
    [ -n "$port" ] || return 0
    ossl s_client -connect "127.0.0.1:$port" ${args[@]+"${args[@]}"} </dev/null > "$S_CLIENT_OUT" 2>&1 || true
    # An s_client that never connected would leave the server waiting for its one connection, so
    # it is given one, with no certificate.
    grep -q '^connection from' "$CV_OUT" \
        || "$OPENSSL" s_client -connect "127.0.0.1:$port" </dev/null >/dev/null 2>&1 || true
}

# tls_once BACKEND KEY EXPECT [--only]: certval tls server, verifying with BACKEND, takes one
# connection, from s_client with KEY's certificate. Whether its verdict was EXPECT, the line it
# prints for the client: an accepted client with success, a rejected one with status 1.
tls_once() {
    local b=$1 key=$2 expect=$3 status=0 want=1 pid
    shift 3
    local cargs=(--crypto "$b")
    [ "$b" != pkcs11 ] || cargs+=("${P11_ARGS[@]}")
    : > "$CV_OUT"
    : > "$S_CLIENT_OUT"
    rm -f "$TLS_DONE"
    tls_client "$key" &
    pid=$!
    cv tls server 127.0.0.1:0 --cert "$PKI/p256.crt" --key "$PKI/p256.key" --anchor "$PKI/ca.crt" \
        --connections 1 ${TLS_SERVER_ARGS[@]+"${TLS_SERVER_ARGS[@]}"} "${cargs[@]}" "$@" || status=$?
    : > "$TLS_DONE"
    wait "$pid" || true
    case $expect in accepted*) want=0 ;; esac
    [ "$status" = "$want" ] && contains "$(cat "$CV_OUT")" "$expect"
}

# tls_case CASE KEY EXPECT: under each choice, with --only and then, if the verdict is not EXPECT,
# with software behind the choice. The choice holds no key here, so there is no `no` or n/a.
tls_case() {
    CASE=$1; local key=$2 expect=$3 b only_said
    logcase "$OP  $CASE"
    for b in $BACKENDS; do
        if tls_once "$b" "$key" "$expect" --only; then record "$b" ok; continue; fi
        only_said="$(cat "$CV_OUT")"$'\n'"$(cat "$CV_ERR")"
        if [ "$b" != software ] && tls_once "$b" "$key" "$expect"; then
            note "$b" sw "with --only: $only_said"
            record "$b" sw; continue
        fi
        note "$b" FAIL "$LAST_CMD"$'\n'"expected: $expect"$'\n'"with --only: $only_said"$'\n'"without: $(cat "$CV_OUT")"$'\n'"$(cat "$CV_ERR")"$'\n'"s_client: $(cat "$S_CLIENT_OUT")"
        record "$b" FAIL
    done
}

# And the other way round: certval tls client presents a certificate to openssl s_server.

S_SERVER_OUT=$WORK/s_server.out
S_SERVER_PORT=""
TLS_CLIENT_ARGS=()

# start_s_server ARGS...: openssl s_server on a loopback port it picks, with ARGS, until
# stop_s_server. -www keeps it from reading stdin, and -state has it say when it has verified the
# client's handshake signature. Its output is appended to, so that it can be emptied between
# connections. Returns 1 when it does not start.
start_s_server() {
    local i
    : > "$S_SERVER_OUT"
    logcmd "$OPENSSL" s_server -accept 127.0.0.1:0 -cert tls-server.crt -key tls-server.key \
        -CAfile ca.crt -www -state "$@"
    (cd "$PKI" && exec "$OPENSSL" s_server -accept 127.0.0.1:0 -cert tls-server.crt \
        -key tls-server.key -CAfile ca.crt -www -state "$@") </dev/null >> "$S_SERVER_OUT" 2>&1 &
    S_SERVER_PID=$!
    for i in $(seq 1 50); do
        S_SERVER_PORT=$(sed -n 's/^ACCEPT 127\.0\.0\.1:\([0-9]*\).*/\1/p' "$S_SERVER_OUT")
        [ -z "$S_SERVER_PORT" ] || return 0
        sleep 0.1
    done
    stop_s_server
    return 1
}

openssl_verifies_handshake() {
    if ! grep -q '^client certificate: sent ' "$CV_OUT"; then
        CHECK_MSG="certval sent no certificate: $(cat "$CV_OUT")"; return 1
    fi
    if ! grep -q 'read certificate verify' "$S_SERVER_OUT"; then
        CHECK_MSG="openssl did not verify the handshake signature: $(cat "$S_SERVER_OUT")"; return 1
    fi
}
certval_was_not_asked() {
    if ! grep -q '^client certificate: the server did not ask for one' "$CV_OUT"; then
        CHECK_MSG="certval: $(cat "$CV_OUT")"; return 1
    fi
}

# tls_client_case CASE KEY CHECK S_SERVER_ARGS...: certval tls client connects to s_server, run
# with S_SERVER_ARGS, with KEY's certificate and key under each choice; CHECK is as for attempt.
tls_client_case() {
    CASE=$1; local key=$2 check=$3 b
    shift 3
    logcase "$OP  $CASE"
    if ! start_s_server "$@"; then
        openssl_cannot "openssl s_server $*: $(cat "$S_SERVER_OUT")"; return
    fi
    for b in $BACKENDS; do
        if ! key_args sign "$key" "$b"; then record "$b" n/a; continue; fi
        : > "$S_SERVER_OUT"
        attempt "$b" ok "$check" tls client "127.0.0.1:$S_SERVER_PORT" --servername tls.example \
            --anchor "$PKI/ca.crt" ${TLS_CLIENT_ARGS[@]+"${TLS_CLIENT_ARGS[@]}"} "${KEY_ARGS[@]}"
    done
    stop_s_server
}

# tls_refused_once BACKEND [--only]: whether certval tls client, presenting the certificate under
# another CA, reports with status 1 that openssl refused it.
tls_refused_once() {
    local b=$1 status=0
    shift
    : > "$S_SERVER_OUT"
    cv tls client "127.0.0.1:$S_SERVER_PORT" --servername tls.example --anchor "$PKI/ca.crt" \
        --tls13 --cert "$PKI/stranger.crt" --key "$PKI/stranger.key" --crypto "$b" "$@" || status=$?
    [ "$status" = 1 ] && grep -q '^client certificate: refused by the server: .*UnknownCA' "$CV_OUT"
}

tls_refused_case() {
    CASE=$1; local b only_said
    logcase "$OP  $CASE"
    if ! start_s_server -Verify 5 -verify_return_error; then
        openssl_cannot "openssl s_server -Verify: $(cat "$S_SERVER_OUT")"; return
    fi
    for b in $BACKENDS; do
        # The certificate under another CA is a file, which is not put on a token.
        if [ "$b" = pkcs11 ]; then record "$b" n/a; continue; fi
        if tls_refused_once "$b" --only; then record "$b" ok; continue; fi
        only_said="$(cat "$CV_OUT")"$'\n'"$(cat "$CV_ERR")"
        if [ "$b" != software ] && tls_refused_once "$b"; then
            note "$b" sw "with --only: $only_said"
            record "$b" sw; continue
        fi
        note "$b" FAIL "$LAST_CMD"$'\n'"expected: refused by the server"$'\n'"with --only: $only_said"$'\n'"without: $(cat "$CV_OUT")"$'\n'"$(cat "$CV_ERR")"$'\n'"s_server: $(cat "$S_SERVER_OUT")"
        record "$b" FAIL
    done
    stop_s_server
}

if wanted tls; then
    OP=tls
    echo "== tls (certval tls server judges the certificate openssl s_client presents)"
    ossl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout stranger.key \
        -out stranger.crt -subj "/CN=stranger" -days 2 2>/dev/null
    TLS_SERVER_ARGS=(--tls13)
    for k in $RSA_KEYS $EC_KEYS $DSA_KEYS; do
        tls_case "$k client certificate, TLS 1.3" "$k" "accepted: the certificate the client sent"
    done
    TLS_SERVER_ARGS=(--tls12)
    for k in rsa2048 p256; do
        tls_case "$k client certificate, TLS 1.2" "$k" "accepted: the certificate the client sent"
    done
    TLS_SERVER_ARGS=()
    tls_case "a certificate under another CA is rejected" stranger "rejected: UnknownIssuer"
    tls_case "no client certificate is rejected" "" "rejected: the client sent no certificate"

    if contains "$(certval tls client -h 2>&1)" '--ca-cert'; then
        echo "== tls (certval tls client presents a certificate, openssl s_server verifies)"
        printf 'basicConstraints=CA:FALSE\nsubjectAltName=DNS:tls.example\n' > "$PKI/tls-server.ext"
        ossl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out tls-server.key 2>/dev/null
        ossl req -new -key tls-server.key -subj "/CN=tls.example" -out tls-server.csr
        ossl x509 -req -in tls-server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
            -extfile tls-server.ext -out tls-server.crt 2>/dev/null
        TLS_CLIENT_ARGS=(--tls13)
        for k in $RSA_KEYS $EC_KEYS $DSA_KEYS; do
            tls_client_case "certval presents $k, TLS 1.3" "$k" openssl_verifies_handshake \
                -Verify 5 -verify_return_error
        done
        TLS_CLIENT_ARGS=(--tls12)
        for k in rsa2048 p256; do
            tls_client_case "certval presents $k, TLS 1.2" "$k" openssl_verifies_handshake \
                -Verify 5 -verify_return_error
        done
        TLS_CLIENT_ARGS=()
        tls_refused_case "certval's certificate under another CA is refused"
        tls_client_case "certval is not asked for a certificate" p256 certval_was_not_asked
    else
        echo "certval's tls client presents no certificate: tls runs with tls server only"
    fi
fi

# ---- pkcs12: certval pkcs12 create writes and openssl reads; openssl writes and certval inspects

P12_PASSWORD='certval openssl-interop'
P12=$WORK/p12.p12
# Arguments openssl needs to read or write what a case uses: -legacy for RC2.
P12_OSSL_ARGS=()

# p12_cell OUTCOME [TEXT]: the case's cell, which is software's; every other choice's is n/a.
p12_cell() {
    local b
    for b in $BACKENDS; do
        if [ "$b" = software ]; then record "$b" "$1"; else record "$b" n/a; fi
    done
    [ -z "${2:-}" ] || note software "$1" "$2"
}

# p12_same_der KIND FILE1 FILE2: whether the two PEM files (KIND x509, or pkey for the public
# half of a private key) hold the same thing.
p12_same_der() {
    case $1 in
        x509)
            ossl x509 -in "$2" -outform DER -out "$WORK/p12-a.der" 2>/dev/null || return 1
            ossl x509 -in "$3" -outform DER -out "$WORK/p12-b.der" 2>/dev/null || return 1 ;;
        pkey)
            ossl pkey -in "$2" -pubout -outform DER -out "$WORK/p12-a.der" 2>/dev/null || return 1
            ossl pkey -in "$3" -pubout -outform DER -out "$WORK/p12-b.der" 2>/dev/null || return 1 ;;
    esac
    cmp -s "$WORK/p12-a.der" "$WORK/p12-b.der"
}

# p12_write_case CASE KEY ARGS...: certval pkcs12 create puts KEY and its certificate in a file,
# with ARGS; openssl must give back that certificate and that key, the test CA's certificate
# when ARGS has --ca-cert and the name when it has --friendly-name, and refuse another password.
p12_write_case() {
    CASE=$1; local key=$2 err arg name="" with_ca=0 pass=(-passin "pass:$P12_PASSWORD")
    shift 2
    logcase "$OP  $CASE"
    for arg in "$@"; do
        [ "$name" != next ] || name=$arg
        case $arg in --ca-cert) with_ca=1 ;; --friendly-name) name=next ;; esac
    done
    rm -f "$P12"
    if ! cv pkcs12 create --cert "$PKI/$key.crt" --key "$PKI/$key.key" --out "$P12" \
            --password "$P12_PASSWORD" "$@"; then
        p12_cell FAIL "$LAST_CMD"$'\n'"$(cat "$CV_ERR")"; return
    fi
    if ! err=$(ossl pkcs12 -in "$P12" -clcerts -nokeys -out "$WORK/p12-cert.pem" "${pass[@]}" \
            ${P12_OSSL_ARGS[@]+"${P12_OSSL_ARGS[@]}"} 2>&1); then
        p12_cell DIFFER "$LAST_CMD"$'\n'"openssl pkcs12 did not read the file: $err"; return
    fi
    if ! p12_same_der x509 "$WORK/p12-cert.pem" "$PKI/$key.crt"; then
        p12_cell DIFFER "$LAST_CMD"$'\n'"the certificate openssl found is not $key.crt"; return
    fi
    if ! err=$(ossl pkcs12 -in "$P12" -nocerts -nodes -out "$WORK/p12-key.pem" "${pass[@]}" \
            ${P12_OSSL_ARGS[@]+"${P12_OSSL_ARGS[@]}"} 2>&1); then
        p12_cell DIFFER "$LAST_CMD"$'\n'"openssl pkcs12 did not give the key: $err"; return
    fi
    if ! p12_same_der pkey "$WORK/p12-key.pem" "$PKI/$key.key"; then
        p12_cell DIFFER "$LAST_CMD"$'\n'"the key openssl found is not $key.key"; return
    fi
    if [ "$with_ca" = 1 ]; then
        if ! ossl pkcs12 -in "$P12" -cacerts -nokeys -out "$WORK/p12-ca.pem" "${pass[@]}" \
                ${P12_OSSL_ARGS[@]+"${P12_OSSL_ARGS[@]}"} 2>/dev/null \
                || ! p12_same_der x509 "$WORK/p12-ca.pem" "$PKI/ca.crt"; then
            p12_cell DIFFER "$LAST_CMD"$'\n'"the CA certificate openssl found is not ca.crt"; return
        fi
    fi
    if [ -n "$name" ] && ! grep -q "friendlyName: $name\$" "$WORK/p12-cert.pem"; then
        p12_cell DIFFER "$LAST_CMD"$'\n'"openssl does not show the name $name: $(grep friendlyName "$WORK/p12-cert.pem" || true)"
        return
    fi
    if ossl pkcs12 -in "$P12" -noout -passin "pass:not $P12_PASSWORD" \
            ${P12_OSSL_ARGS[@]+"${P12_OSSL_ARGS[@]}"} >/dev/null 2>&1; then
        p12_cell DIFFER "$LAST_CMD"$'\n'"openssl opened the file with another password"; return
    fi
    p12_cell ok
}

# p12_read_case CASE KEY EXPECT SHOWS OPENSSL_ARGS...: openssl pkcs12 -export puts KEY and its
# certificate in a file, with OPENSSL_ARGS; certval pkcs12 inspect must show the certificate, the
# key's algorithm and each line of SHOWS (fixed strings, one a line), and refuse another password.
# With an EXPECT of unsupported, certval must refuse the file instead. An OPENSSL_ARGS of
# -passout sets the password, which is otherwise the script's.
p12_read_case() {
    CASE=$1; local key=$2 expect=$3 shows=$4 err line arg password=$P12_PASSWORD next=0
    shift 4
    logcase "$OP  $CASE"
    for arg in "$@"; do
        [ "$next" = 0 ] || { password=${arg#pass:}; next=0; }
        [ "$arg" != -passout ] || next=1
    done
    local pass=()
    [ "$password" != "$P12_PASSWORD" ] || pass=(-passout "pass:$P12_PASSWORD")
    rm -f "$P12"
    if ! err=$(ossl pkcs12 -export -in "$key.crt" -inkey "$key.key" -out "$P12" \
            ${pass[@]+"${pass[@]}"} "$@" 2>&1); then
        p12_cell OSSL "openssl pkcs12 -export $*: $err"; return
    fi
    if ! cv pkcs12 inspect "$P12" --password "$password"; then
        if [ "$expect" = unsupported ]; then p12_cell unsupported; return; fi
        p12_cell FAIL "$LAST_CMD"$'\n'"$(cat "$CV_ERR")"; return
    fi
    if [ "$expect" = unsupported ]; then
        p12_cell DIFFER "expected unsupported, but certval succeeded: $LAST_CMD"; return
    fi
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        if ! grep -qF -- "$line" "$CV_OUT"; then
            p12_cell DIFFER "$LAST_CMD"$'\n'"certval does not show: $line"$'\n'"$(cat "$CV_OUT")"; return
        fi
    done <<EOT
    Subject:     CN=$key
Private key:
$shows
EOT
    if cv pkcs12 inspect "$P12" --password "not $password"; then
        p12_cell DIFFER "$LAST_CMD"$'\n'"certval opened the file with another password"; return
    fi
    p12_cell ok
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
    echo "== pkcs12 (certval writes and openssl reads; openssl writes and certval inspects)"
    AES256='PBES2: AES-256-CBC, PBKDF2 with HMAC-SHA-256'
    # 2048 iterations where the case is not about the count, to keep the run short.
    for k in $RSA_KEYS $EC_KEYS $DSA_KEYS; do
        p12_write_case "certval writes $k" "$k" --iterations 2048
    done
    p12_write_case "certval writes p256, its defaults" p256
    for kdf in pbkdf2-sha256 pbkdf2-sha384 pbkdf2-sha512; do
        p12_write_case "certval writes p256 --kdf $kdf" p256 --iterations 2048 --kdf "$kdf"
    done
    for enc in aes128-cbc aes192-cbc aes256-cbc; do
        p12_write_case "certval writes p256 --enc $enc" p256 --iterations 2048 --enc "$enc"
    done
    for mac in hmac-sha256 hmac-sha384 hmac-sha512; do
        p12_write_case "certval writes p256 --mac $mac" p256 --iterations 2048 --mac "$mac"
    done
    p12_write_case "certval writes p256 with the CA and a name" p256 --iterations 2048 \
        --ca-cert "$PKI/ca.crt" --friendly-name "a friendly name"

    for k in $RSA_KEYS $EC_KEYS $DSA_KEYS; do
        p12_read_case "openssl writes $k" "$k" ok "MAC verified"
    done
    for cipher in AES-128-CBC AES-192-CBC AES-256-CBC; do
        p12_read_case "openssl writes p256 $cipher" p256 ok \
            "Encrypted safe:  PBES2: $cipher, PBKDF2 with HMAC-SHA-256"$'\n'"Shrouded key:    PBES2: $cipher, PBKDF2 with HMAC-SHA-256" \
            -certpbe "$cipher" -keypbe "$cipher"
    done
    for digest in SHA256:SHA-256 SHA384:SHA-384 SHA512:SHA-512; do
        p12_read_case "openssl writes p256 -macalg ${digest%%:*}" p256 ok \
            "MAC:             HMAC-${digest#*:}, 2048 iterations"$'\n'"MAC verified" -macalg "${digest%%:*}"
    done
    p12_read_case "openssl writes p256 -iter 10000" p256 ok \
        "MAC:             HMAC-SHA-256, 10000 iterations"$'\n'"Encrypted safe:  $AES256, 10000 iterations" -iter 10000
    p12_read_case "openssl writes p256 with the CA and a name" p256 ok \
        "    Name:        a friendly name"$'\n'"Additional certificate:"$'\n'"    Subject:     CN=certval openssl-interop CA" \
        -certfile ca.crt -name "a friendly name"
    p12_read_case "openssl writes p256 without a MAC" p256 ok "MAC:             none" -nomac
    p12_read_case "openssl writes p256, certificates in the clear" p256 ok "Shrouded key:    $AES256" -certpbe NONE
    p12_read_case "openssl writes p256, an empty password" p256 ok "MAC verified" -passout pass:
    p12_read_case "openssl writes p256, the key unshrouded" p256 unsupported "" -keypbe NONE
    if contains "$("$OPENSSL" pkcs12 -help 2>&1)" pbmac1_pbkdf2; then
        p12_read_case "openssl writes p256 with PBMAC1" p256 unsupported "" -pbmac1_pbkdf2
    else
        P12_LEFT_OUT="left out of pkcs12: PBMAC1 (openssl $version has no -pbmac1_pbkdf2)"
    fi

    if contains "$(certval pkcs12 create -h 2>&1)" legacy-pbe; then
        p12_write_case "certval writes p256 --legacy-pbe sha-3des" p256 --iterations 2048 --legacy-pbe sha-3des
        p12_write_case "certval writes p256 --mac hmac-sha1" p256 --iterations 2048 --mac hmac-sha1
        p12_read_case "openssl writes p256 with 3DES" p256 ok "MAC verified" \
            -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES
        p12_read_case "openssl writes p256 -macalg SHA1" p256 ok "MAC:             HMAC-SHA-1"$'\n'"MAC verified" -macalg SHA1
        p12_read_case "openssl writes p256 with 3DES and AES" p256 ok "Shrouded key:    $AES256" \
            -certpbe PBE-SHA1-3DES
        if ossl list -providers -provider legacy >/dev/null 2>&1; then
            P12_OSSL_ARGS=(-legacy)
            p12_write_case "certval writes p256 --legacy-pbe sha-rc2-128" p256 --iterations 2048 --legacy-pbe sha-rc2-128
            P12_OSSL_ARGS=()
            p12_read_case "openssl writes p256 with RC2-40 (its -legacy)" p256 ok "MAC verified" -legacy
        else
            P12_LEFT_OUT="${P12_LEFT_OUT:+$P12_LEFT_OUT"$'\n'"}left out of pkcs12: RC2 (openssl has no legacy provider)"
        fi
    else
        P12_LEFT_OUT="${P12_LEFT_OUT:+$P12_LEFT_OUT"$'\n'"}left out of pkcs12: 3DES, RC2 and a SHA-1 MAC (certval is built without the legacy feature)"
    fi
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
    ! wanted ts || [ -z "$DSA_KEYS" ] || echo "left out of ts: ML-DSA authorities (openssl ts cannot sign with ML-DSA)"
    [ -z "$P12_LEFT_OUT" ] || printf '%s\n' "$P12_LEFT_OUT"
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
echo "results: $WORK/summary.txt, $RESULTS; explanations: $REPORT"
if grep -qE $'\t(FAIL|DIFFER|OSSL)$' "$RESULTS"; then exit 1; fi
exit 0
