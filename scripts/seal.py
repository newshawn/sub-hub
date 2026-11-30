#!/usr/bin/env python3
"""Seal local vault.local.json into index.html using PBKDF2-HMAC-SHA256 + AES-256-GCM.

Zero plaintext credentials, IPs, UUIDs, or subscription tokens are written to index.html.
"""
import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ITERATIONS = 600_000
PLACEHOLDER = "/*__VAULT_PAYLOAD__*/null"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _extract_url_tokens(val: str, tokens: list[str]) -> None:
    if not val:
        return
    tokens.append(val)
    tokens.extend(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", val))
    tokens.extend(re.findall(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", val))
    for seg in val.split("/"):
        seg_clean = seg.split("?")[0]
        if len(seg_clean) >= 12 and not seg_clean.startswith("http") and ":" not in seg_clean and "." not in seg_clean:
            tokens.append(seg_clean)


def collect_sensitive_tokens(vault: dict) -> list[str]:
    tokens = []
    _extract_url_tokens(vault.get("serverProbeUrl") or "", tokens)
    for node in vault.get("nodes", []):
        for key in ("subUrl", "vlessUri", "statsUrl", "pongUrl", "probeUrl", "pingMeUrl"):
            _extract_url_tokens(node.get(key) or "", tokens)
    return sorted(set(t for t in tokens if len(t) >= 8))


def main():
    repo = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Encrypt vault.local.json into index.html")
    parser.add_argument("--vault", default=str(repo / "vault.local.json"))
    parser.add_argument("--template", default=str(repo / "template.html"))
    parser.add_argument("--out", default=str(repo / "index.html"))
    parser.add_argument("--user", default=os.environ.get("SUB_HUB_USER", ""))
    parser.add_argument("--password", default=os.environ.get("SUB_HUB_PASS", ""))
    args = parser.parse_args()

    vault_path = Path(args.vault)
    template_path = Path(args.template)
    out_path = Path(args.out)

    if not vault_path.exists():
        print(f"[error] Vault file not found: {vault_path}", file=sys.stderr)
        sys.exit(1)

    username = args.user.strip() or input("Username: ").strip()
    password = args.password or getpass.getpass("Passphrase: ")
    if not username or len(password) < 12:
        print("[error] Username must be non-empty and passphrase must be at least 12 characters.", file=sys.stderr)
        sys.exit(1)

    with open(vault_path, "r", encoding="utf-8") as f:
        vault = json.load(f)

    plaintext = json.dumps(vault, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    salt = os.urandom(16)
    iv = os.urandom(12)
    secret_material = f"{username}:{password}".encode("utf-8")
    key = hashlib.pbkdf2_hmac("sha256", secret_material, salt, ITERATIONS, dklen=32)
    ciphertext = AESGCM(key).encrypt(iv, plaintext, None)

    envelope = {
        "v": 1,
        "alg": "AES-256-GCM",
        "kdf": "PBKDF2-SHA256",
        "iter": ITERATIONS,
        "salt": b64(salt),
        "iv": b64(iv),
        "ct": b64(ciphertext),
    }

    template_html = template_path.read_text(encoding="utf-8")
    if PLACEHOLDER not in template_html:
        print(f"[error] Placeholder {PLACEHOLDER!r} not found in {template_path}", file=sys.stderr)
        sys.exit(1)

    rendered = template_html.replace(PLACEHOLDER, json.dumps(envelope, separators=(",", ":")), 1)

    # Built-in zero-leakage audit
    sensitive = collect_sensitive_tokens(vault)
    leaked = [tok for tok in sensitive if tok in rendered]
    if leaked:
        print(f"[error] LEAK AUDIT FAILED! Detected {len(leaked)} sensitive token(s) in output (redacted for safety).", file=sys.stderr)
        sys.exit(2)

    out_path.write_text(rendered, encoding="utf-8")
    print(f"[ok] Sealed {len(plaintext)} bytes -> {out_path} (PBKDF2 {ITERATIONS} iters + AES-256-GCM, 0 leaks across {len(sensitive)} tokens)")


if __name__ == "__main__":
    main()
