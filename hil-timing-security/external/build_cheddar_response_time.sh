#!/bin/bash
# Build Cheddar's command-line response_time tool in a Debian container (GNAT + gprbuild).
# The Cheddar clone is mounted read-write only for its object directories.
set -e
cd "$(dirname "$0")"
docker run --rm -v "$PWD/cheddar":/cheddar -w /cheddar/src debian:stable bash -c '
  apt-get update -qq >/dev/null && apt-get install -y -qq gnat gprbuild make >/dev/null &&
  gnat --version | head -1 &&
  export CHEDDAR_DIR=/cheddar GPR_PROJECT_PATH=/cheddar/src/gpr:/cheddar/required_packages/xmlada &&
  gprbuild -p -j8 -XBuild=Release -P gpr/response_time.gpr 2>&1 | tail -25 &&
  ls -la /cheddar/src/response_time'
