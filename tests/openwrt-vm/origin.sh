#!/bin/sh
set -eu
cr=$(printf '\r')
read_header() {
  while IFS= read -r line; do
    [ "$line" = "$cr" ] && return 0
  done
  return 1
}
IFS= read -r request
case "$request" in
    'CONNECT 192.0.2.1:80 '*)
        read_header
        printf 'HTTP/1.1 200 Connection established\r\n\r\n'
        IFS= read -r request ;;
esac
case "$request" in
    'GET /check '*|'GET http://192.0.2.1/check '*|'HEAD /check '*) ;;
    *) exit 1 ;;
esac
read_header
printf 'HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nwan-pass'
