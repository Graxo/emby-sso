#!/bin/sh
# Sign this pipeline's build as a release and publish it on the licence service.
#
# A release manifest is what makes a version install itself, through the update
# button, on every licensed customer's Emby server. It is a JWT signed with the
# RELEASE key, and that key is in no file, no CI variable and no runner: it sits
# in OpenBao's transit engine, non-exportable, and all anybody can do with it is
# ask OpenBao to sign.
#
# WHO MAY ASK. This job presents the ID token GitLab minted for it. OpenBao's
# role only accepts one from THIS project, on a PROTECTED TAG, in the
# environment `release-signing`, and answers with a token that lives ten
# minutes and can do one thing: transit/sign with the release key. GitLab sets
# those claims; a job cannot choose them. So what guards a release is who may
# push a protected v* tag - which is the act that has always meant "release
# this".
#
# WHAT IS SIGNED is the file the build job of this same pipeline produced,
# checked against that job's checksum before anything is asked of OpenBao. What
# is published is checked again by the licence service (signature against the
# release public key, a newer version, its own download address, the file's
# hash) and a third time by every plugin before it installs anything.
#
# Safe to run twice: when the service already offers exactly this version and
# this file, nothing is signed and the job succeeds.
#
# usage: sign-release.sh <version> <Emby.Sso.dll> <Emby.Sso.dll.sha256>
#
# Environment:
#   BAO_ID_TOKEN      the job's ID token (id_tokens: in .gitlab-ci.yml)
#   BAO_ADDR          OpenBao's address
#   HOMELAB_ROOT_CA   the CA that signed OpenBao's certificate, as PEM
#   BAO_ROLE          default emby-sso-release-signing
#   BAO_KEY           default emby-release
#   RELEASE_KEY_ID    the `kid` plugins expect; see ReleasePublicKey.cs
#   LICENCE_SERVICE   default https://license.koper.cloud
set -eu

usage='usage: sign-release.sh <version> <Emby.Sso.dll> <Emby.Sso.dll.sha256>'
version="${1:?$usage}"
dll="${2:?$usage}"
checksum_file="${3:?$usage}"

role="${BAO_ROLE:-emby-sso-release-signing}"
key="${BAO_KEY:-emby-release}"
key_id="${RELEASE_KEY_ID:-56468f4a15dd461e}"
service="${LICENCE_SERVICE:-https://license.koper.cloud}"
service="${service%/}"

# Ten years, like every manifest before this one: a manifest does not expire in
# any way that matters, the version comparison is what retires it.
lifetime=315360000

fail() {
    echo "sign-release: $*" >&2
    exit 1
}

if ! printf '%s' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
    fail "'$version' is not a version."
fi

[ -f "$dll" ] || fail "no file at $dll"
[ -f "$checksum_file" ] || fail "no checksum at $checksum_file"

b64url() {
    base64 -w0 | tr '+/' '-_' | tr -d '='
}

# Decodes one base64url segment. A JWT drops the padding, base64 wants it back.
unb64url() {
    segment="$(cat | tr '_-' '/+')"
    case $((${#segment} % 4)) in
        2) segment="$segment==" ;;
        3) segment="$segment=" ;;
    esac
    printf '%s' "$segment" | base64 -d 2>/dev/null
}

# The string value of one property in a small, flat JSON document, or nothing.
# Enough for what is read here - a version, a hash, a token - and it means the
# job needs nothing that is not already in the build image.
json_string() {
    sed -n 's/.*"'"$1"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1
}

sha="$(sha256sum "$dll" | cut -d' ' -f1)"
expected="$(cut -d' ' -f1 < "$checksum_file")"

if [ "$sha" != "$expected" ]; then
    echo "sign-release: the file is not the one the build job checksummed." >&2
    echo "  expected $expected" >&2
    echo "  actual   $sha" >&2
    fail "nothing was signed."
fi

work="$(mktemp -d)"
token_header=""

cleanup() {
    # The token is good for ten minutes and one thing; give it back anyway.
    if [ -n "$token_header" ] && [ -f "$token_header" ]; then
        curl -s $bao_tls -X POST -H @"$token_header" "$BAO_ADDR/v1/auth/token/revoke-self" -o /dev/null || true
    fi
    rm -rf "$work"
}

bao_tls=""
trap cleanup EXIT INT TERM

# --- already published? --------------------------------------------------------

published_manifest() {
    curl -s --max-time 30 "$service/v1/release" | json_string manifest
}

published_payload() {
    printf '%s' "$1" | cut -d. -f2 | unb64url
}

current="$(published_manifest || true)"

if [ -n "$current" ]; then
    current_payload="$(published_payload "$current")"
    current_version="$(printf '%s' "$current_payload" | json_string sub)"
    current_sha="$(printf '%s' "$current_payload" | json_string sha256)"

    echo "sign-release: the service currently offers ${current_version:-nothing readable}"

    if [ "$current_version" = "$version" ]; then
        if [ "$current_sha" = "$sha" ]; then
            echo "sign-release: $version with this exact file is already published. Nothing to do."
            exit 0
        fi

        echo "sign-release: the service already offers $version, but for a DIFFERENT file." >&2
        echo "  published $current_sha" >&2
        echo "  this build $sha" >&2
        fail "a version is published once. Cut a new version instead of re-tagging this one."
    fi
fi

# --- what is to be signed ------------------------------------------------------

now="$(date -u +%s)"
header='{"alg":"RS256","kid":"'"$key_id"'","typ":"JWT"}'
payload='{"iss":"urn:emby-sso:release","sub":"'"$version"'","sha256":"'"$sha"'","url":"'"$service"'/v1/release/download","iat":'"$now"',"nbf":'"$now"',"exp":'"$((now + lifetime))"'}'

signing_input="$(printf '%s' "$header" | b64url).$(printf '%s' "$payload" | b64url)"

echo "sign-release: version $version"
echo "sign-release: sha256  $sha"
echo "sign-release: url     $service/v1/release/download"

# --- OpenBao: log in as this job, sign, nothing else ---------------------------

[ -n "${BAO_ADDR:-}" ] || fail "BAO_ADDR is not set."
[ -n "${BAO_ID_TOKEN:-}" ] || fail "BAO_ID_TOKEN is not set - the job needs id_tokens: in .gitlab-ci.yml."

BAO_ADDR="${BAO_ADDR%/}"

if [ -n "${HOMELAB_ROOT_CA:-}" ]; then
    printf '%s\n' "$HOMELAB_ROOT_CA" > "$work/ca.crt"
    bao_tls="--cacert $work/ca.crt"
fi

# The ID token and the OpenBao token reach curl through files, never argv,
# where anything on the runner that can list processes could read them.
printf '{"role":"%s","jwt":"%s"}' "$role" "$BAO_ID_TOKEN" > "$work/login.json"

status="$(curl -s $bao_tls --max-time 30 -o "$work/login.out" -w '%{http_code}' \
    -X POST --data @"$work/login.json" "$BAO_ADDR/v1/auth/gitlab/login" || true)"

if [ "$status" != "200" ]; then
    echo "sign-release: OpenBao refused this job (HTTP $status)." >&2
    echo "  The role only accepts this project, on a PROTECTED tag, in the environment" >&2
    echo "  release-signing. An unprotected v* tag is the usual reason: protect v* under" >&2
    echo "  Settings > Repository > Protected tags and push the tag again." >&2
    sed 's/"client_token"[^,}]*//' "$work/login.out" | head -c 400 >&2 || true
    echo >&2
    fail "nothing was signed."
fi

client_token="$(json_string client_token < "$work/login.out")"
[ -n "$client_token" ] || fail "OpenBao answered 200 without a token."

token_header="$work/token"
printf 'X-Vault-Token: %s' "$client_token" > "$token_header"
unset client_token

# RS256 is RSASSA-PKCS1-v1_5 over SHA-256. OpenBao's default for an RSA key is
# PSS, which no plugin would accept, so both are named.
printf '{"input":"%s","hash_algorithm":"sha2-256","signature_algorithm":"pkcs1v15"}' \
    "$(printf '%s' "$signing_input" | base64 -w0)" > "$work/sign.json"

status="$(curl -s $bao_tls --max-time 30 -o "$work/sign.out" -w '%{http_code}' \
    -X POST -H @"$token_header" --data @"$work/sign.json" "$BAO_ADDR/v1/transit/sign/$key" || true)"

if [ "$status" != "200" ]; then
    head -c 400 "$work/sign.out" >&2 || true
    echo >&2
    fail "OpenBao did not sign (HTTP $status). Nothing was published."
fi

# "vault:v1:<standard base64>". A JWT wants base64url without padding.
signature="$(json_string signature < "$work/sign.out" | sed 's/^[a-z]*:v[0-9]*://' | tr '+/' '-_' | tr -d '=')"
[ -n "$signature" ] || fail "OpenBao answered 200 without a signature."

manifest="$signing_input.$signature"
printf '%s\n' "$manifest" > "$work/manifest.txt"

echo "sign-release: signed with $key (kid $key_id)"

# --- publish, and check what is actually served --------------------------------

# The service runs the real check: this manifest against the release public key
# it was configured with, the version, the address, the file's hash. A manifest
# signed by any other key stops here with nothing stored.
status="$(curl -s --max-time 180 -o "$work/publish.out" -w '%{http_code}' \
    -X POST \
    --form-string "manifest=$manifest" \
    -F "plugin=@$dll;type=application/octet-stream" \
    "$service/v1/release" || true)"

if [ "$status" != "200" ]; then
    echo "sign-release: the licence service refused the release (HTTP $status):" >&2
    head -c 600 "$work/publish.out" >&2 || true
    echo >&2
    fail "nothing was published."
fi

served="$(published_manifest || true)"

if [ "$served" != "$manifest" ]; then
    fail "published, but $service/v1/release does not return the manifest that was just signed."
fi

served_sha="$(curl -s --max-time 180 "$service/v1/release/download" | sha256sum | cut -d' ' -f1)"

if [ "$served_sha" != "$sha" ]; then
    echo "sign-release: the service serves a different file than the one signed for." >&2
    echo "  signed $sha" >&2
    echo "  served $served_sha" >&2
    fail "every plugin will refuse that download. Publish again."
fi

echo "sign-release: $version is published and $service serves exactly that file."
echo "sign-release: each licensed server is offered it at its next daily check;"
echo "sign-release: nothing installs until an administrator presses the button."
