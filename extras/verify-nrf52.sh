#!/usr/bin/env bash
# Compile both integration paths. No upload or firmware flashing.
set -eu
root="$(cd "$(dirname "$0")/.." && pwd)"
for example in Backends CryptoSelfTest BleCryptoStress
do
    arduino-cli compile --fqbn "arduinonrf:nrf52:${BOARD:-supermini_nrf52840}" \
        --library "$root" "$@" "$root/examples/$example"
done
