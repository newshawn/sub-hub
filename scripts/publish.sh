#!/usr/bin/env bash
set -euo pipefail

REPO="/Users/xuexiang/Documents/diy_software/sub-hub"
PY="$REPO/.venv/bin/python3"
SVC_USER="sub-hub-seal-user"
SVC_PASS="sub-hub-seal-pass"

if [[ "${1:-}" == "--init" ]]; then
  read -r -p "Sub-Hub Username [shawn]: " input_user
  input_user="${input_user:-shawn}"
  read -r -s -p "Sub-Hub Passphrase: " input_pass
  echo
  if [[ ${#input_pass} -lt 12 ]]; then
    echo "[error] Passphrase must be at least 12 characters." >&2
    exit 1
  fi
  read -r -s -p "Confirm Passphrase: " confirm_pass
  echo
  if [[ "$input_pass" != "$confirm_pass" ]]; then
    echo "[error] Passphrases do not match." >&2
    exit 1
  fi
  security add-generic-password -U -a "$USER" -s "$SVC_USER" -w "$input_user"
  security add-generic-password -U -a "$USER" -s "$SVC_PASS" -w "$input_pass"
  echo "[ok] Credentials saved securely to macOS Keychain ($SVC_USER / $SVC_PASS)."
  exit 0
fi

if [[ ! -x "$PY" ]]; then
  echo "[error] Missing virtualenv at $PY" >&2
  exit 1
fi

SUB_HUB_USER="$(security find-generic-password -a "$USER" -s "$SVC_USER" -w 2>/dev/null || true)"
SUB_HUB_PASS="$(security find-generic-password -a "$USER" -s "$SVC_PASS" -w 2>/dev/null || true)"

if [[ -z "$SUB_HUB_USER" || -z "$SUB_HUB_PASS" ]]; then
  echo "[error] Keychain credentials not found. Run 'sub-hub-push --init' once first." >&2
  exit 1
fi

cd "$REPO"
SUB_HUB_USER="$SUB_HUB_USER" SUB_HUB_PASS="$SUB_HUB_PASS" "$PY" "$REPO/scripts/seal.py"
unset SUB_HUB_PASS

git add -u
if git diff --cached --name-only | grep -qx "vault.local.json"; then
  git reset HEAD vault.local.json >/dev/null
  echo "[error] Refused to stage vault.local.json!" >&2
  exit 2
fi

if git diff --cached --quiet; then
  echo "[ok] No tracked changes to commit."
  exit 0
fi

MSG="${1:-Update sub-hub}"
git commit -m "$MSG"
git push
echo "[ok] Published sub-hub to GitHub Pages."
