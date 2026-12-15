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
import stat
import sys
import tempfile
import urllib.parse
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ITERATIONS = 600_000
PLACEHOLDER = "/*__VAULT_PAYLOAD__*/null"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


SENSITIVE_KEY_HINTS = ("password", "passwd", "secret", "token", "key", "pbk", "sid", "auth", "credential")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _is_sensitive_key(key: str) -> bool:
    lk = (key or "").lower()
    return any(h in lk for h in SENSITIVE_KEY_HINTS)


def _extract_url_tokens(val: str, tokens: list[str], key_hint: str = "") -> None:
    if not val:
        return
    tokens.extend(IPV4_RE.findall(val))
    tokens.extend(UUID_RE.findall(val))
    if _is_sensitive_key(key_hint) and len(val) >= 6:
        tokens.append(val)
    if "://" in val:
        tokens.append(val)
        try:
            parsed = urllib.parse.urlsplit(val)
        except ValueError:
            return
        for cred in (parsed.username, parsed.password):
            if cred:
                if len(cred) >= 6:
                    tokens.append(cred)
                unquoted = urllib.parse.unquote(cred)
                if unquoted != cred and len(unquoted) >= 6:
                    tokens.append(unquoted)
        for seg in parsed.path.split("/"):
            if len(seg) >= 12 and ":" not in seg and not seg.endswith((".html", ".json", ".yaml", ".yml")):
                tokens.append(seg)
        for qkey, qvals in urllib.parse.parse_qs(parsed.query, keep_blank_values=False).items():
            for qv in qvals:
                if _is_sensitive_key(qkey) and len(qv) >= 6:
                    tokens.append(qv)
                elif len(qv) >= 12 and not qv.startswith("xtls-"):
                    tokens.append(qv)


def _walk_vault(obj, tokens: list[str], parent_key: str = "") -> None:
    if parent_key in ("qr", "nekoboxQr"):
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            _walk_vault(v, tokens, k)
    elif isinstance(obj, list):
        for item in obj:
            _walk_vault(item, tokens, parent_key)
    elif isinstance(obj, str):
        _extract_url_tokens(obj, tokens, parent_key)


def collect_sensitive_tokens(vault, extra_secrets: list[str] | None = None) -> list[str]:
    tokens: list[str] = []
    _walk_vault(vault, tokens)
    public_node_ids: set[str] = set()
    if isinstance(vault, dict) and isinstance(vault.get("nodes"), list):
        for item in vault["nodes"]:
            if isinstance(item, dict) and isinstance(item.get("id"), str):
                nid = item["id"].strip()
                if re.fullmatch(r"[a-z][a-z0-9_-]{1,24}", nid):
                    public_node_ids.add(nid)
    for sec in (extra_secrets or []):
        if sec and len(sec) >= 6:
            tokens.append(sec)
    return sorted(
        set(
            t for t in tokens
            if (len(t) >= 6 or IPV4_RE.fullmatch(t)) and t not in public_node_ids
        )
    )


def find_leaked_tokens(rendered: str, sensitive: list[str]) -> list[str]:
    leaked: list[str] = []
    for tok in sensitive:
        if tok in rendered:
            leaked.append(tok)
            continue
        quoted = urllib.parse.quote(tok, safe="")
        if quoted != tok and len(quoted) >= 6 and quoted in rendered:
            leaked.append(tok)
            continue
        if len(tok) >= 6 and b64(tok.encode("utf-8")) in rendered:
            leaked.append(tok)
    return leaked


def encrypt_vault(vault, username: str, password: str, iterations: int = ITERATIONS) -> tuple[dict, int]:
    plaintext = json.dumps(vault, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    salt = os.urandom(16)
    iv = os.urandom(12)
    secret_material = f"{username}:{password}".encode("utf-8")
    key = hashlib.pbkdf2_hmac("sha256", secret_material, salt, iterations, dklen=32)
    ciphertext = AESGCM(key).encrypt(iv, plaintext, None)
    envelope = {
        "v": 1,
        "alg": "AES-256-GCM",
        "kdf": "PBKDF2-SHA256",
        "iter": iterations,
        "salt": b64(salt),
        "iv": b64(iv),
        "ct": b64(ciphertext),
    }
    return envelope, len(plaintext)


def render_sealed_html(template_html: str, envelope: dict) -> str:
    count = template_html.count(PLACEHOLDER)
    if count != 1:
        raise ValueError(f"Expected exactly 1 placeholder {PLACEHOLDER!r}, found {count}")
    return template_html.replace(PLACEHOLDER, json.dumps(envelope, separators=(",", ":")), 1)


def atomic_write_text(out_path: Path, content: str) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    mode = stat.S_IMODE(out_path.stat().st_mode) if out_path.exists() else 0o644
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=out_path.parent,
            prefix=f".{out_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write(content)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, out_path)
    except BaseException:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _resolve_credentials(user_arg: str | None, pass_arg: str | None) -> tuple[str, str]:
    try:
        if user_arg is not None:
            username = user_arg.strip()
        else:
            env_user = os.environ.get("SUB_HUB_USER", "").strip()
            username = env_user or input("Username: ").strip()

        if pass_arg is not None:
            password = pass_arg
        else:
            env_pass = os.environ.get("SUB_HUB_PASS", "")
            password = env_pass or getpass.getpass("Passphrase: ")
    except EOFError:
        return "", ""
    return username, password


def main(argv: list[str] | None = None):
    repo = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Encrypt vault.local.json into index.html")
    parser.add_argument("--vault", default=str(repo / "vault.local.json"))
    parser.add_argument("--template", default=str(repo / "template.html"))
    parser.add_argument("--out", default=str(repo / "index.html"))
    parser.add_argument("--user", default=None)
    parser.add_argument("--password", default=None)
    args = parser.parse_args(argv)

    vault_path = Path(args.vault)
    template_path = Path(args.template)
    out_path = Path(args.out)

    if not vault_path.is_file():
        print(f"[error] Vault file not found: {vault_path}", file=sys.stderr)
        sys.exit(1)
    if not template_path.is_file():
        print(f"[error] Template file not found: {template_path}", file=sys.stderr)
        sys.exit(1)

    username, password = _resolve_credentials(args.user, args.password)
    if not username or len(password) < 12:
        print("[error] Username must be non-empty and passphrase must be at least 12 characters.", file=sys.stderr)
        sys.exit(1)

    try:
        with open(vault_path, "r", encoding="utf-8") as f:
            vault = json.load(f)
        envelope, plaintext_len = encrypt_vault(vault, username, password)
    except (json.JSONDecodeError, ValueError) as exc:
        print(f"[error] Invalid vault JSON in {vault_path}: {exc}", file=sys.stderr)
        sys.exit(1)

    template_html = template_path.read_text(encoding="utf-8")
    try:
        rendered = render_sealed_html(template_html, envelope)
    except ValueError as exc:
        print(f"[error] {exc} in {template_path}", file=sys.stderr)
        sys.exit(1)

    # Built-in zero-leakage audit
    sensitive = collect_sensitive_tokens(vault, extra_secrets=[password])
    leaked = find_leaked_tokens(rendered, sensitive)
    if leaked:
        print(f"[error] LEAK AUDIT FAILED! Detected {len(leaked)} sensitive token(s) in output (redacted for safety).", file=sys.stderr)
        sys.exit(2)

    atomic_write_text(out_path, rendered)
    print(f"[ok] Sealed {plaintext_len} bytes -> {out_path} (PBKDF2 {ITERATIONS} iters + AES-256-GCM, 0 leaks across {len(sensitive)} tokens)")


if __name__ == "__main__":
    main()
