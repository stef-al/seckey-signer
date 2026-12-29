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

export LC_ALL=C  # Encode bytes, including each byte of a UTF-8 character.

usage_error() {
  printf '%s\n' "$1" >&2
  exit 2
}

(( $# == 6 || $# == 7 )) || usage_error "Usage: $0 KEY.pem CERT.pem AUTHID BASE_URL CONTREP DOCID [sha256|sha1]"
key=$1 cert=$2 authId=$3 base=$4 contRep=$5 docId=$6 md=${7-sha256}

for id in "$authId" "$contRep" "$docId"; do
  [[ $id =~ [^[:space:]] ]] || usage_error 'AUTHID, CONTREP and DOCID must be nonblank'
done

# Accept a hostname or a bracketed IPv6 address, an optional port and a path.
base_pattern='^https?://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:([0-9]{1,5}))?(/[^?#[:space:][:cntrl:]\\]*)?$'
if [[ ! $base =~ $base_pattern ]] || (( 10#${BASH_REMATCH[3]:-0} > 65535 )); then
  usage_error 'Expected an HTTP(S) base URL without credentials, query or fragment'
fi
case $md in
  sha256|sha1) ;;
  *) usage_error 'Digest must be sha256 or sha1' ;;
esac

# Match the Java signer, including SAP's escaping of the tilde.
enc() {
  local s=$1 out='' c i
  for ((i = 0; i < ${#s}; i++)); do
    c=${s:i:1}
    case $c in
      [A-Za-z0-9._,-]) out+=$c ;;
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

if [[ -z $secKey ]]; then
  printf '%s\n' 'OpenSSL returned an empty signature' >&2
  exit 1
fi
secKey=$(enc "$secKey")
printf '%s\n' "$base?info&pVersion=0045&contRep=$contRep&docId=$docId&accessMode=r&authId=$authId&expiration=$expiration&secKey=$secKey"
