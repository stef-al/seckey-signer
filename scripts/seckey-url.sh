#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Prints a signed "info" URL for OpenText Archive Center, to test a certificate and its SecKey settings.
#
#   ./seckey-url.sh KEY.pem CERT.pem AUTHID BASE_URL CONTREP DOCID [sha256|sha1]
#
#   AUTHID    ID under which the certificate is stored in Archive Center
#   BASE_URL  everything before the "?", for example https://archive.example.com:8090/archive
#
# The request only reads, and the URL is valid for 10 minutes. Needs bash and OpenSSL.
set -euo pipefail

if [ $# -lt 6 ]; then sed -n '4,11p' "$0" | cut -c3- >&2; exit 2; fi
key=$1 cert=$2 authId=$3 base=$4 contRep=$5 docId=$6 md=${7:-sha256}

# Percent-encode everything except unreserved characters and the comma.
enc() {
  local LC_ALL=C s=$1 out='' c i
  for ((i = 0; i < ${#s}; i++)); do
    c=${s:i:1}
    case $c in
      [A-Za-z0-9._~,-]) out+=$c ;;
      *) printf -v c '%%%02X' "'$c"; out+=$c ;;
    esac
  done
  printf '%s' "$out"
}

contRep=$(enc "$contRep") docId=$(enc "$docId") authId=$(enc "$authId")
expiration=$(date -u -d '+10 minutes' +%Y%m%d%H%M%S 2>/dev/null || date -u -v+10M +%Y%m%d%H%M%S)

# The signed message: values only, in URL order, no separators, no line break at the end.
message="${contRep}${docId}r${authId}${expiration}"

secKey=$(printf '%s' "$message" |
  openssl cms -sign -binary -nocerts -nosmimecap -md "$md" -signer "$cert" -inkey "$key" -outform DER |
  openssl base64 -A)

echo "message: $message" >&2
echo "$base?info&pVersion=0045&contRep=$contRep&docId=$docId&accessMode=r&authId=$authId&expiration=$expiration&secKey=$(enc "$secKey")"
