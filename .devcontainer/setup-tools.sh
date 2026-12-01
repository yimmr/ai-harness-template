#!/usr/bin/env bash
set -euo pipefail

# Pinned tool versions for reproducible AI Harness Devbox
BUF_VERSION="1.47.2"
LEFTHOOK_VERSION="1.10.10"
GITLEAKS_VERSION="8.21.2"
SEMGREP_VERSION="1.99.0"
REPOMIX_VERSION="0.2.21"
PNPM_VERSION="9.15.4"
UV_VERSION="0.5.14"
RUFF_VERSION="0.8.6"
CARGO_DENY_VERSION="0.16.3"
PLAYWRIGHT_VERSION="1.49.1"

ARCH_RAW="$(uname -m)"
case "${ARCH_RAW}" in
  x86_64|amd64)
    ARCH_GO="amd64"
    ARCH_ALT="x86_64"
    ARCH_LEFTHOOK="x86_64"
    ARCH_GITLEAKS="x64"
    ;;
  aarch64|arm64)
    ARCH_GO="arm64"
    ARCH_ALT="aarch64"
    ARCH_LEFTHOOK="arm64"
    ARCH_GITLEAKS="arm64"
    ;;
  *)
    echo "Unsupported architecture: ${ARCH_RAW}" >&2
    exit 1
    ;;
esac

export PATH="${HOME}/.local/bin:${HOME}/.cargo/bin:/usr/local/bin:${PATH}"

run_sudo() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  else
    sudo "$@"
  fi
}

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "[setup-tools] Installing base OS packages (ripgrep, python-is-python3, curl)..."
run_sudo apt-get update -y
run_sudo apt-get install -y --no-install-recommends \
  ca-certificates \
  curl \
  python-is-python3 \
  ripgrep \
  tar

echo "[setup-tools] Installing buf v${BUF_VERSION}..."
curl -fsSL \
  "https://github.com/bufbuild/buf/releases/download/v${BUF_VERSION}/buf-Linux-${ARCH_ALT}" \
  -o "${TMP_DIR}/buf"
run_sudo install -m 0755 "${TMP_DIR}/buf" /usr/local/bin/buf

echo "[setup-tools] Installing lefthook v${LEFTHOOK_VERSION}..."
curl -fsSL \
  "https://github.com/evilmartians/lefthook/releases/download/v${LEFTHOOK_VERSION}/lefthook_${LEFTHOOK_VERSION}_Linux_${ARCH_LEFTHOOK}.gz" \
  -o "${TMP_DIR}/lefthook.gz"
gunzip -f "${TMP_DIR}/lefthook.gz"
run_sudo install -m 0755 "${TMP_DIR}/lefthook" /usr/local/bin/lefthook

echo "[setup-tools] Installing gitleaks v${GITLEAKS_VERSION}..."
curl -fsSL \
  "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${ARCH_GITLEAKS}.tar.gz" \
  -o "${TMP_DIR}/gitleaks.tar.gz"
tar -xzf "${TMP_DIR}/gitleaks.tar.gz" -C "${TMP_DIR}" gitleaks
run_sudo install -m 0755 "${TMP_DIR}/gitleaks" /usr/local/bin/gitleaks

echo "[setup-tools] Installing pnpm@${PNPM_VERSION} and repomix@${REPOMIX_VERSION}..."
npm install -g "pnpm@${PNPM_VERSION}" "repomix@${REPOMIX_VERSION}"

echo "[setup-tools] Installing uv@${UV_VERSION}, ruff@${RUFF_VERSION}, semgrep@${SEMGREP_VERSION}..."
curl -fsSL "https://astral.sh/uv/${UV_VERSION}/install.sh" | env UV_INSTALL_DIR="${HOME}/.local/bin" sh
"${HOME}/.local/bin/uv" tool install --force "ruff==${RUFF_VERSION}"
"${HOME}/.local/bin/uv" tool install --force "semgrep==${SEMGREP_VERSION}"

for bin_name in uv ruff semgrep; do
  if [ -x "${HOME}/.local/bin/${bin_name}" ]; then
    run_sudo ln -sf "${HOME}/.local/bin/${bin_name}" "/usr/local/bin/${bin_name}"
  fi
done

echo "[setup-tools] Installing cargo-deny@${CARGO_DENY_VERSION}..."
if command -v cargo >/dev/null 2>&1; then
  cargo install --locked cargo-deny --version "${CARGO_DENY_VERSION}"
  if [ -x "${HOME}/.cargo/bin/cargo-deny" ]; then
    run_sudo ln -sf "${HOME}/.cargo/bin/cargo-deny" /usr/local/bin/cargo-deny
  fi
fi

echo "[setup-tools] Installing Playwright system dependencies (playwright@${PLAYWRIGHT_VERSION})..."
if command -v npx >/dev/null 2>&1; then
  run_sudo env "PATH=${PATH}" npx --yes "playwright@${PLAYWRIGHT_VERSION}" install-deps chromium || \
    npx --yes "playwright@${PLAYWRIGHT_VERSION}" install-deps chromium
fi

echo "[setup-tools] Done (${ARCH_GO}/${ARCH_ALT})."
