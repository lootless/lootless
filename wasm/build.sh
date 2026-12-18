#!/bin/sh
# Reproducible build of the wasm tier engine (QuickJS + glue.c) inside a pinned container.
#   sh wasm/build.sh            (from the repository root; requires Docker)
#
# Every input is pinned:
#   - build image:   debian bookworm-slim by digest
#   - toolchain:     wasi-sdk 34 release tarball, verified against the sha256 GitHub publishes for the asset
#   - engine source: quickjs-ng v0.18.0, checked out by commit hash (content-addressed)
# The output hash is recorded in src/isolation/wasm-engine.js and verified every time the engine is loaded.
set -eu

IMAGE='debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e'
WASI_SDK_URL='https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-34/wasi-sdk-34.0-x86_64-linux.tar.gz'
WASI_SDK_SHA256='b761e3a0721dbae9c09a0059e5fdb2bf917d1b4a8a7b430fb3b5aafb0984b2c4'
QUICKJS_REPO='https://github.com/quickjs-ng/quickjs.git'
QUICKJS_COMMIT='d7215b0ad3fc2c562e8317fd9bca058fd4863804'
MAX_MEMORY=67108864   # 64MB: hard cap on each instance's linear memory (memory.grow fails beyond it)

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MSYS_NO_PATHCONV=1 docker run --rm \
  -e WASI_SDK_URL="$WASI_SDK_URL" -e WASI_SDK_SHA256="$WASI_SDK_SHA256" \
  -e QUICKJS_REPO="$QUICKJS_REPO" -e QUICKJS_COMMIT="$QUICKJS_COMMIT" -e MAX_MEMORY="$MAX_MEMORY" \
  -v "$ROOT/wasm:/work/wasm:ro" -v "$ROOT/src/isolation/vendor:/out" \
  "$IMAGE" sh -euc '
    apt-get update -qq >/dev/null
    apt-get install -y -qq --no-install-recommends ca-certificates curl git >/dev/null
    cd /tmp
    curl -fsSL "$WASI_SDK_URL" -o wasi-sdk.tar.gz
    echo "$WASI_SDK_SHA256  wasi-sdk.tar.gz" | sha256sum -c -
    mkdir wasi-sdk && tar -xzf wasi-sdk.tar.gz -C wasi-sdk --strip-components=1
    git clone -q "$QUICKJS_REPO" quickjs
    git -C quickjs checkout -q "$QUICKJS_COMMIT"
    test "$(git -C quickjs rev-parse HEAD)" = "$QUICKJS_COMMIT"
    cd quickjs
    /tmp/wasi-sdk/bin/clang --target=wasm32-wasip1 -O2 -DNDEBUG \
      -D_WASI_EMULATED_PROCESS_CLOCKS -D_WASI_EMULATED_SIGNAL -DQUICKJS_NG_BUILD \
      -mexec-model=reactor -I. \
      quickjs.c libregexp.c libunicode.c dtoa.c /work/wasm/glue.c \
      -lwasi-emulated-process-clocks -lwasi-emulated-signal \
      -Wl,--max-memory=$MAX_MEMORY -Wl,-z,stack-size=1048576 -Wl,--strip-all \
      -o /out/quickjs.wasm
    chmod 644 /out/quickjs.wasm   # clang marks its output executable; keep the committed mode
    sha256sum /out/quickjs.wasm
  '
