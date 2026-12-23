#!/bin/sh
# TowardsTrust CLI (`tt`) friction-free POSIX installer for macOS & Linux.
# Downloads the reproducible release archive and verifies its SHA-256 checksum against SHA256SUMS.

set -eu

REPO="${TT_CLI_REPO:-towardstrust/cli}"
VERSION="${TT_VERSION:-latest}"

uname_s="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "${uname_s}" in
  darwin) GOOS="darwin" ;;
  linux)  GOOS="linux" ;;
  *)
    echo "error: unsupported OS '${uname_s}'. Use 'go install github.com/${REPO}/cmd/tt@latest' instead." >&2
    exit 1
    ;;
esac

uname_m="$(uname -m)"
case "${uname_m}" in
  x86_64|amd64)  GOARCH="amd64" ;;
  arm64|aarch64) GOARCH="arm64" ;;
  *)
    echo "error: unsupported CPU architecture '${uname_m}'. Use 'go install github.com/${REPO}/cmd/tt@latest' instead." >&2
    exit 1
    ;;
esac

if [ "${VERSION}" = "latest" ]; then
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | tr ',' '\n' | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  if [ -z "${TAG}" ]; then
    echo "error: unable to resolve latest release tag from GitHub (${REPO})" >&2
    exit 1
  fi
else
  case "${VERSION}" in
    v*) TAG="${VERSION}" ;;
    *)  TAG="v${VERSION}" ;;
  esac
fi

case "${TAG}" in
  v*[!0-9A-Za-z._-]*|v|""|*..*|*/*)
    echo "error: invalid release tag '${TAG}'" >&2
    exit 1
    ;;
  v[0-9]*)
    ;;
  *)
    echo "error: unexpected release tag format '${TAG}'" >&2
    exit 1
    ;;
esac

VER_NUM="${TAG#v}"
ARCHIVE="tt_${VER_NUM}_${GOOS}_${GOARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT INT TERM

echo "Downloading tt ${TAG} (${GOOS}/${GOARCH})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"

EXPECTED_SHA="$(awk -v f="${ARCHIVE}" '$2 == f || $2 == "*"f {print tolower($1)}' "${TMP_DIR}/SHA256SUMS" | head -n 1)"
case "${EXPECTED_SHA}" in
  [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])
    ;;
  *)
    echo "error: valid 64-char SHA-256 for ${ARCHIVE} not found in SHA256SUMS" >&2
    exit 1
    ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print tolower($1)}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print tolower($1)}')"
else
  ACTUAL_SHA="$(openssl dgst -sha256 "${TMP_DIR}/${ARCHIVE}" | awk '{print tolower($NF)}')"
fi

if [ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]; then
  echo "error: SHA-256 checksum mismatch for ${ARCHIVE} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})" >&2
  exit 1
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}" tt

INSTALL_DIR="${TT_INSTALL_DIR:-}"
if [ -z "${INSTALL_DIR}" ]; then
  if [ -d "/usr/local/bin" ] && [ -w "/usr/local/bin" ]; then
    INSTALL_DIR="/usr/local/bin"
  else
    INSTALL_DIR="${HOME}/.local/bin"
    mkdir -p "${INSTALL_DIR}"
  fi
fi

install -m 0755 "${TMP_DIR}/tt" "${INSTALL_DIR}/tt"
echo "Installed tt ${TAG} to ${INSTALL_DIR}/tt"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Note: add ${INSTALL_DIR} to your PATH to run 'tt' from anywhere." ;;
esac
