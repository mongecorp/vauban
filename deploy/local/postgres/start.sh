#!/bin/sh
# Starts the image's PostgreSQL over TLS alone. The key is copied, as PostgreSQL takes only one that
# it owns.

set -eu

install -o postgres -g postgres -m 600 /vauban/tls/server.key /tmp/server.key
exec docker-entrypoint.sh postgres \
  -c ssl=on -c ssl_cert_file=/vauban/tls/server.crt -c ssl_key_file=/tmp/server.key \
  -c hba_file=/vauban/pg_hba.conf
