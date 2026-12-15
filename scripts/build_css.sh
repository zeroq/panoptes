#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="v3.4.17"
BIN=".cache/tailwindcss"

if [ ! -x "$BIN" ]; then
  mkdir -p .cache
  case "$(uname -s)" in
    Darwin) os="macos" ;;
    Linux) os="linux" ;;
    *) echo "Unsupported OS: $(uname -s)" >&2; exit 1 ;;
  esac
  case "$(uname -m)" in
    arm64 | aarch64) arch="arm64" ;;
    x86_64 | amd64) arch="x64" ;;
    *) echo "Unsupported arch: $(uname -m)" >&2; exit 1 ;;
  esac
  url="https://github.com/tailwindlabs/tailwindcss/releases/download/${VERSION}/tailwindcss-${os}-${arch}"
  echo "Downloading Tailwind ${VERSION} (${os}-${arch})..."
  curl -fsSL "$url" -o "$BIN"
  chmod +x "$BIN"
fi

"$BIN" -c tailwind.config.js -i static/css/input.css -o static/css/app.css --minify
