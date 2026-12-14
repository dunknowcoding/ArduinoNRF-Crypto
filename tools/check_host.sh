#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp)
trap 'rm -f "$out"' EXIT
c++ -std=c++11 -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=all \
  -Isrc tools/test_soft_aead.cpp src/backends/Soft{Aes128,AesGcm,ChaChaPoly}.cpp -o "$out"
"$out"
python3 - <<'PY'
import pathlib, re
header = pathlib.Path("src/ArduinoNRF_Crypto.h").read_text()
parts = [re.search(r"#define ARDUINONRF_CRYPTO_VERSION_" + field + r" (\d+)", header)[1]
         for field in ("MAJOR", "MINOR", "PATCH")]
version = ".".join(parts)
assert f'#define ARDUINONRF_CRYPTO_VERSION "{version}"' in header
for path in ("library.properties", "library.properties.onchip"):
    assert "version=" + version in pathlib.Path(path).read_text().splitlines()
print("Package versions match", version)
PY
