#!/usr/bin/env bash
# Shared toolchain resolution for every CI / evidence script.
#
# Source this file; do not execute it. It never hard-codes a machine-specific path.
#
#   SENSIFAI_TOOLS_ROOT  optional directory holding pinned toolchains laid out as
#                        <root>/go/bin, <root>/protoc/bin and <root>/bin; prepended to PATH.
#   SENSIFAI_REQUIRE     space-separated tools this script needs (default: "cargo protoc").
#
# Pinned versions live here so evidence states exactly what was used. A version mismatch
# is a warning (so contributors are not blocked), a missing tool is a hard error.

SENSIFAI_PIN_PROTOC="37.0"
SENSIFAI_PIN_GO="go1.27.5"

if [[ -n "${SENSIFAI_TOOLS_ROOT:-}" ]]; then
  for sub in go/bin protoc/bin bin; do
    if [[ -d "$SENSIFAI_TOOLS_ROOT/$sub" ]]; then
      PATH="$SENSIFAI_TOOLS_ROOT/$sub:$PATH"
    fi
  done
fi
if [[ -d "$HOME/.cargo/bin" ]]; then
  PATH="$HOME/.cargo/bin:$PATH"
fi
export PATH

sensifai_hint() {
  case "$1" in
    cargo|rustc) echo "install rustup (https://rustup.rs); rust-toolchain.toml selects the pinned toolchain" ;;
    protoc) echo "apt-get install protobuf-compiler, or set SENSIFAI_TOOLS_ROOT / PROTOC (pinned: libprotoc $SENSIFAI_PIN_PROTOC)" ;;
    go) echo "install Go (pinned: $SENSIFAI_PIN_GO via go.mod 'toolchain'), or set SENSIFAI_TOOLS_ROOT" ;;
    docker) echo "install Docker Engine with the compose plugin" ;;
    python3) echo "install Python 3" ;;
    *) echo "install $1" ;;
  esac
}

sensifai_missing=0
for tool in ${SENSIFAI_REQUIRE:-cargo protoc}; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: required tool '$tool' not found on PATH -> $(sensifai_hint "$tool")" >&2
    sensifai_missing=1
  fi
done
if [[ "$sensifai_missing" -ne 0 ]]; then
  exit 1
fi

if command -v protoc >/dev/null 2>&1; then
  export PROTOC="${PROTOC:-$(command -v protoc)}"
  got="$(protoc --version | awk '{print $2}')"
  [[ "$got" == "$SENSIFAI_PIN_PROTOC" ]] || echo "WARN: protoc $got != pinned $SENSIFAI_PIN_PROTOC (generated code may differ)" >&2
fi
if command -v go >/dev/null 2>&1; then
  got="$(go env GOVERSION 2>/dev/null || true)"
  [[ "$got" == "$SENSIFAI_PIN_GO" ]] || echo "WARN: $got != pinned $SENSIFAI_PIN_GO" >&2
fi

echo "toolchain: $(cargo --version 2>/dev/null) | protoc $(protoc --version 2>/dev/null | awk '{print $2}') | $(go env GOVERSION 2>/dev/null || echo 'go n/a')"
