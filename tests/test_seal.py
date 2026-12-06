"""Property-based and regression tests for scripts/seal.py.

Security invariant: tests NEVER read vault.local.json or write index.html.
All operations run strictly on synthetic payloads inside TemporaryDirectory().
"""
from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import json
import os
import random
import re
import stat
import string
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
TEMPLATE_PATH = REPO_ROOT / "template.html"
SEAL_SCRIPT = SCRIPTS_DIR / "seal.py"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import seal  # noqa: E402

VAULT_SCRIPT_RE = re.compile(
    r'<script\s+id="vault-data"\s+type="application/json">(.*?)</script>',
    re.DOTALL,
)

PROPERTY_SEED = 20261206
PROPERTY_CASES = 220

EDGE_UNICODE_POOL = [
    "🇯🇵 东京专线 · 晚高峰优化",
    "🇭🇰 香港 IPLC「测试节点」",
    "🇩🇪 法兰克福 · 低延迟主力 🚀✨",
    "👨‍👩‍👧‍👦 家庭组·多设备同步",
    "e\u0301 vs \u00e9 (NFD/NFC)",
    "العربية · עברית · Ελληνικά · Кириллица",
    "𠀀𠀁𠀂 CJK Ext-B",
    "line\u2028sep\u2029para",
    "null\u0000byte\\backslash\"quote'apostrophe",
]

HTML_BREAK_POOL = [
    "</script><script>alert(1)</script>",
    "</SCRIPT><!--break-->",
    "<!-- comment -->",
    "]]></script>",
    "/*__VAULT_PAYLOAD__*/null",
    "<img src=x onerror=alert('xss')>",
]


def extract_envelope(sealed_html: str) -> dict:
    matches = VAULT_SCRIPT_RE.findall(sealed_html)
    if len(matches) != 1:
        raise AssertionError(f"Expected 1 vault-data script tag, found {len(matches)}")
    raw = matches[0].strip()
    if seal.PLACEHOLDER in sealed_html:
        raise AssertionError("Unreplaced placeholder remains in sealed HTML")
    return json.loads(raw)


def derive_key(username: str, password: str, salt: bytes, iterations: int) -> bytes:
    secret_material = f"{username}:{password}".encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", secret_material, salt, iterations, dklen=32)


def decrypt_envelope(envelope: dict, username: str, password: str) -> object:
    salt = base64.b64decode(envelope["salt"])
    iv = base64.b64decode(envelope["iv"])
    ct = base64.b64decode(envelope["ct"])
    iterations = int(envelope["iter"])
    key = derive_key(username, password, salt, iterations)
    plaintext = AESGCM(key).decrypt(iv, ct, None)
    return json.loads(plaintext.decode("utf-8"))


def flip_one_bit(data: bytes, rng: random.Random) -> bytes:
    buf = bytearray(data)
    byte_idx = rng.randrange(len(buf))
    bit_mask = 1 << rng.randrange(8)
    buf[byte_idx] ^= bit_mask
    return bytes(buf)


def _rand_token(rng: random.Random, length: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def _rand_uuid(rng: random.Random) -> str:
    hex_chars = "0123456789abcdef"
    parts = [8, 4, 4, 4, 12]
    return "-".join("".join(rng.choice(hex_chars) for _ in range(n)) for n in parts)


def _rand_ipv4(rng: random.Random) -> str:
    # Use RFC 5737 / private synthetic ranges to avoid accidental collisions with anything real
    prefix = rng.choice([(198, 51, 100), (203, 0, 113), (192, 0, 2), (10, rng.randint(10, 240), rng.randint(1, 250))])
    return f"{prefix[0]}.{prefix[1]}.{prefix[2]}.{rng.randint(1, 254)}"


def generate_synthetic_case(idx: int, rng: random.Random) -> dict:
    """Build a deterministic synthetic case with payload, credentials, and tracked secrets."""
    user_variants = [
        f"u_{idx}_{_rand_token(rng, 6)}",
        f"用户_{idx}_{_rand_token(rng, 5)}",
        f"ops:admin:{idx}:{_rand_token(rng, 4)}",
        f"  spaced_{idx}_{_rand_token(rng, 5)}  ",
        f"🚀user_{idx}_{_rand_token(rng, 4)}",
    ]
    raw_user = user_variants[idx % len(user_variants)]
    username = raw_user.strip()

    pass_alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+:/?~"
    pass_len = rng.randint(12, 56)
    password = _rand_token(rng, pass_len, pass_alphabet)
    if idx % 5 == 0:
        password = f"口令-{password}-🔑"
    elif idx % 7 == 0:
        password = f"  {password}  "
    elif idx % 11 == 0:
        password = f"a:b:{password}:c"

    # Collect high-entropy synthetic secrets that must NEVER appear in sealed HTML
    tracked_secrets: list[str] = [password]

    mode = idx % 8
    if mode == 0:
        payload: object = {}
    elif mode == 1:
        payload = []
    elif mode == 2:
        # Empty lists/objects + HTML-breaking strings + edge Unicode
        secret_tok = f"tok_{idx}_{_rand_token(rng, 18)}"
        node_name = f"节点-{idx}-{rng.choice(EDGE_UNICODE_POOL)}-{_rand_token(rng, 8)}"
        tracked_secrets.extend([secret_tok, node_name])
        payload = {
            "updated": "2026-12-06",
            "nodes": [],
            "emptyObj": {},
            "htmlBreaker": rng.choice(HTML_BREAK_POOL),
            "secretToken": secret_tok,
            "nodeName": node_name,
            "nested": {"a": [None, True, False, 0, -42, 3.14159, {"deep": rng.choice(EDGE_UNICODE_POOL)}]},
        }
    else:
        node_count = rng.randint(1, 4)
        nodes = []
        for j in range(node_count):
            uid = _rand_uuid(rng)
            ip = _rand_ipv4(rng)
            path_tok = _rand_token(rng, rng.randint(16, 48))
            query_secret = _rand_token(rng, rng.randint(16, 36))
            node_pwd = _rand_token(rng, rng.randint(14, 28), string.ascii_letters + string.digits + "_-~")
            extra_pad = _rand_token(rng, rng.randint(120, 700)) if (idx + j) % 3 == 0 else _rand_token(rng, 24)
            sub_url = f"https://sub-{idx}-{j}.example.invalid:2096/sub/{path_tok}?token={query_secret}&pad={extra_pad}"
            vless_uri = (
                f"vless://{uid}@{ip}:443?encryption=none&security=reality"
                f"&pbk={_rand_token(rng, 32)}&sid={_rand_token(rng, 16)}#{urllib.parse.quote(f'节点{idx}_{j}')}"
            )
            hy2_uri = f"hysteria2://{node_pwd}@{ip}:8443/?sni=edge-{idx}-{j}.example.invalid&insecure=0"
            node_name = f"{rng.choice(EDGE_UNICODE_POOL)} #{idx}-{j}-{_rand_token(rng, 8)}"
            desc = f"{rng.choice(HTML_BREAK_POOL)} | {rng.choice(EDGE_UNICODE_POOL)}"

            tracked_secrets.extend([sub_url, vless_uri, hy2_uri, uid, ip, path_tok, query_secret, node_pwd, node_name])
            nodes.append(
                {
                    "id": f"node-{idx}-{j}",
                    "name": node_name,
                    "tags": [f"线路-{j}", "测试", rng.choice(HTML_BREAK_POOL)],
                    "desc": desc,
                    "subUrl": sub_url,
                    "vlessUri": vless_uri,
                    "hy2Uri": hy2_uri,
                    "meta": {"latency": round(rng.uniform(10.0, 250.0), 2), "active": bool(j % 2 == 0)},
                }
            )
        probe_tok = _rand_token(rng, 24)
        dav_pwd = _rand_token(rng, 20)
        server_probe_url = f"https://probe-{idx}.example.invalid/api/{probe_tok}/status"
        tracked_secrets.extend([probe_tok, dav_pwd, server_probe_url])
        payload = {
            "updated": f"2026-12-{(idx % 28) + 1:02d}",
            "serverProbeUrl": server_probe_url,
            "aggregateSub": {
                "name": f"⭐ 聚合订阅-{idx}-{_rand_token(rng, 8)}",
                "subUrl": f"https://agg-{idx}.example.invalid/clash/{_rand_token(rng, 24)}.yaml",
                "desc": rng.choice(HTML_BREAK_POOL),
            },
            "nodes": nodes,
            "webdav": {
                "url": f"https://dav.example.invalid/dav/{_rand_token(rng, 18)}/",
                "password": dav_pwd,
                "steps": [rng.choice(EDGE_UNICODE_POOL), rng.choice(HTML_BREAK_POOL)],
            },
            "routingNotes": [rng.choice(EDGE_UNICODE_POOL), ""],
        }
        tracked_secrets.extend([payload["aggregateSub"]["name"], payload["aggregateSub"]["subUrl"]])

    # Deterministic wrong credentials & tamper indices for Invariant 3
    wrong_user = username + "_wrong"
    wrong_pass = password[:-1] + ("A" if password[-1] != "A" else "B")
    return {
        "idx": idx,
        "username": username,
        "password": password,
        "wrong_user": wrong_user,
        "wrong_pass": wrong_pass,
        "payload": payload,
        "tracked_secrets": tracked_secrets,
        "tamper_seed": rng.randrange(1 << 30),
    }


def _assert_zero_leakage(sealed_html: str, tracked_secrets: list[str], case_idx: int) -> None:
    for sec in tracked_secrets:
        if sec in sealed_html:
            raise AssertionError(f"Case {case_idx}: raw secret leaked into sealed HTML")
        quoted = urllib.parse.quote(sec, safe="")
        if quoted in sealed_html:
            raise AssertionError(f"Case {case_idx}: URL-encoded secret leaked into sealed HTML")
        b64_sec = base64.b64encode(sec.encode("utf-8")).decode("ascii")
        if b64_sec in sealed_html:
            raise AssertionError(f"Case {case_idx}: Base64-encoded secret leaked into sealed HTML")


class TestSealProperties(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.template_html = TEMPLATE_PATH.read_text(encoding="utf-8")

    def test_220_randomized_cases_roundtrip_zeroleak_and_tamper_rejection(self) -> None:
        """Fixed-seed 220-case property suite at production PBKDF2 600,000 iterations."""
        rng = random.Random(PROPERTY_SEED)
        cases = [generate_synthetic_case(i, rng) for i in range(PROPERTY_CASES)]

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)

            def verify_case(case: dict) -> tuple[bytes, bytes]:
                idx = case["idx"]
                username = case["username"]
                password = case["password"]
                payload = case["payload"]
                local_rng = random.Random(case["tamper_seed"])

                # Seal into a temporary HTML copy of template.html
                envelope, plaintext_len = seal.encrypt_vault(payload, username, password)
                rendered = seal.render_sealed_html(self.template_html, envelope)
                out_file = tmp_root / f"sealed_{idx}.html"
                seal.atomic_write_text(out_file, rendered)
                sealed_html = out_file.read_text(encoding="utf-8")

                # Built-in leak audit must also report 0 leaks
                sensitive = seal.collect_sensitive_tokens(payload, extra_secrets=[password])
                if seal.find_leaked_tokens(sealed_html, sensitive):
                    raise AssertionError(f"Case {idx}: built-in leak audit reported leak")

                # Invariant 1: Round-trip identity via extracted HTML script payload
                extracted = extract_envelope(sealed_html)
                if extracted != envelope:
                    raise AssertionError(f"Case {idx}: extracted envelope mismatch")
                if extracted["v"] != 1 or extracted["alg"] != "AES-256-GCM" or extracted["kdf"] != "PBKDF2-SHA256":
                    raise AssertionError(f"Case {idx}: unexpected envelope header {extracted}")
                if extracted["iter"] != seal.ITERATIONS:
                    raise AssertionError(f"Case {idx}: unexpected iterations {extracted['iter']}")

                salt = base64.b64decode(extracted["salt"])
                iv = base64.b64decode(extracted["iv"])
                ct = base64.b64decode(extracted["ct"])
                if len(salt) != 16 or len(iv) != 12 or len(ct) != plaintext_len + 16:
                    raise AssertionError(f"Case {idx}: unexpected crypto field lengths")

                key = derive_key(username, password, salt, extracted["iter"])
                decrypted_bytes = AESGCM(key).decrypt(iv, ct, None)
                recovered = json.loads(decrypted_bytes.decode("utf-8"))
                if recovered != payload:
                    raise AssertionError(f"Case {idx}: round-trip payload mismatch")

                # Invariant 2: Zero plaintext leakage (raw, URL-encoded, Base64)
                _assert_zero_leakage(sealed_html, case["tracked_secrets"], idx)

                # Invariant 3: Tamper & wrong-credential rejection
                # 3a. Flip 1 bit in IV
                bad_iv = flip_one_bit(iv, local_rng)
                try:
                    AESGCM(key).decrypt(bad_iv, ct, None)
                    raise AssertionError(f"Case {idx}: 1-bit IV flip unexpectedly succeeded")
                except InvalidTag:
                    pass

                # 3b. Flip 1 bit in ciphertext body (all JSON payloads are >= 2 bytes, e.g. "{}" or "[]")
                ct_body, tag = ct[:-16], ct[-16:]
                bad_body_ct = flip_one_bit(ct_body, local_rng) + tag
                try:
                    AESGCM(key).decrypt(iv, bad_body_ct, None)
                    raise AssertionError(f"Case {idx}: 1-bit ciphertext flip unexpectedly succeeded")
                except InvalidTag:
                    pass

                # 3c. Flip 1 bit in 16-byte GCM authentication tag
                bad_tag_ct = ct_body + flip_one_bit(tag, local_rng)
                try:
                    AESGCM(key).decrypt(iv, bad_tag_ct, None)
                    raise AssertionError(f"Case {idx}: 1-bit auth tag flip unexpectedly succeeded")
                except InvalidTag:
                    pass

                # 3d. Flip 1 bit in salt
                bad_salt = flip_one_bit(salt, local_rng)
                bad_salt_key = derive_key(username, password, bad_salt, extracted["iter"])
                try:
                    AESGCM(bad_salt_key).decrypt(iv, ct, None)
                    raise AssertionError(f"Case {idx}: 1-bit salt flip unexpectedly succeeded")
                except InvalidTag:
                    pass

                # 3e. Wrong username OR wrong passphrase (alternate across all 220 cases, plus both on boundary cases)
                wrong_checks = (
                    [(case["wrong_user"], password), (username, case["wrong_pass"])]
                    if idx < 20
                    else ([(case["wrong_user"], password)] if idx % 2 == 0 else [(username, case["wrong_pass"])])
                )
                for wu, wp in wrong_checks:
                    bad_key = derive_key(wu, wp, salt, extracted["iter"])
                    try:
                        AESGCM(bad_key).decrypt(iv, ct, None)
                        raise AssertionError(f"Case {idx}: wrong credentials unexpectedly succeeded")
                    except InvalidTag:
                        pass

                return salt, iv

            max_workers = min(8, os.cpu_count() or 4)
            salts: set[bytes] = set()
            ivs: set[bytes] = set()
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
                for salt, iv in pool.map(verify_case, cases):
                    salts.add(salt)
                    ivs.add(iv)

            # Every single seal must produce a unique CSPRNG salt and IV
            self.assertEqual(len(salts), PROPERTY_CASES)
            self.assertEqual(len(ivs), PROPERTY_CASES)


class TestSealRegressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.template_html = TEMPLATE_PATH.read_text(encoding="utf-8")

    def _run_cli(self, args: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        clean_env = {k: v for k, v in os.environ.items() if k not in ("SUB_HUB_USER", "SUB_HUB_PASS")}
        if env:
            clean_env.update(env)
        return subprocess.run(
            [sys.executable, str(SEAL_SCRIPT), *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env=clean_env,
            timeout=30,
        )

    def test_template_has_single_vault_placeholder(self) -> None:
        self.assertEqual(self.template_html.count(seal.PLACEHOLDER), 1)
        self.assertIn(f'<script id="vault-data" type="application/json">{seal.PLACEHOLDER}</script>', self.template_html)

    def test_cli_end_to_end_roundtrip_and_zero_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            vault_file = tmp / "synthetic_vault.json"
            tpl_file = tmp / "template_copy.html"
            out_file = tmp / "sealed.html"
            tpl_file.write_text(self.template_html, encoding="utf-8")

            secret_url = "https://sub.example.invalid:2096/sub/VerySecretPathToken987654?token=QuerySecret123456"
            secret_node = "🇯🇵 东京测试节点-XYZ987654321"
            password = "Strong-Passphrase-2026!#测试"
            payload = {
                "updated": "2026-12-06",
                "nodes": [
                    {
                        "id": "jp-test",
                        "name": secret_node,
                        "subUrl": secret_url,
                        "desc": "</script><!--should-not-break-->/*__VAULT_PAYLOAD__*/null",
                    }
                ],
            }
            vault_file.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

            proc = self._run_cli(
                [
                    "--vault", str(vault_file),
                    "--template", str(tpl_file),
                    "--out", str(out_file),
                    "--user", "  alice_test  ",
                    "--password", password,
                ]
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("0 leaks", proc.stdout)
            self.assertTrue(out_file.is_file())

            # No leftover temp files in directory
            leftover_tmps = [p for p in tmp.iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftover_tmps, [])

            # Default mode for newly created HTML should be 0o644 (not NamedTemporaryFile's 0o600)
            self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o644)

            sealed_html = out_file.read_text(encoding="utf-8")
            envelope = extract_envelope(sealed_html)
            recovered = decrypt_envelope(envelope, "alice_test", password)
            self.assertEqual(recovered, payload)
            _assert_zero_leakage(sealed_html, [secret_url, secret_node, password, "VerySecretPathToken987654", "QuerySecret123456"], 0)

    def test_duplicate_placeholder_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            vault_file = tmp / "vault.json"
            tpl_file = tmp / "dup_template.html"
            out_file = tmp / "out.html"
            vault_file.write_text(json.dumps({"ok": True}), encoding="utf-8")
            tpl_file.write_text(f"<!-- {seal.PLACEHOLDER} --><script>{seal.PLACEHOLDER}</script>", encoding="utf-8")

            proc = self._run_cli(
                [
                    "--vault", str(vault_file),
                    "--template", str(tpl_file),
                    "--out", str(out_file),
                    "--user", "alice",
                    "--password", "valid-long-passphrase-123",
                ]
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("Expected exactly 1 placeholder", proc.stderr)
            self.assertFalse(out_file.exists())

    def test_missing_placeholder_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            vault_file = tmp / "vault.json"
            tpl_file = tmp / "no_placeholder.html"
            out_file = tmp / "out.html"
            vault_file.write_text(json.dumps({"ok": True}), encoding="utf-8")
            tpl_file.write_text("<html><body>No marker here</body></html>", encoding="utf-8")

            proc = self._run_cli(
                [
                    "--vault", str(vault_file),
                    "--template", str(tpl_file),
                    "--out", str(out_file),
                    "--user", "alice",
                    "--password", "valid-long-passphrase-123",
                ]
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("Expected exactly 1 placeholder", proc.stderr)
            self.assertFalse(out_file.exists())

    def test_explicit_empty_or_short_credentials_fail_cleanly_without_hanging(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            vault_file = tmp / "vault.json"
            tpl_file = tmp / "tpl.html"
            out_file = tmp / "out.html"
            vault_file.write_text("{}", encoding="utf-8")
            tpl_file.write_text(f"<script>{seal.PLACEHOLDER}</script>", encoding="utf-8")

            bad_pairs = [
                ("", "valid-long-passphrase-123"),
                ("   ", "valid-long-passphrase-123"),
                ("alice", ""),
                ("alice", "short11char"),
            ]
            for user, pwd in bad_pairs:
                with self.subTest(user=user, pwd_len=len(pwd)):
                    proc = self._run_cli(
                        [
                            "--vault", str(vault_file),
                            "--template", str(tpl_file),
                            "--out", str(out_file),
                            "--user", user,
                            "--password", pwd,
                        ]
                    )
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn("Username must be non-empty", proc.stderr)
                    self.assertFalse(out_file.exists())

    def test_nonstandard_json_nan_and_infinity_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            tpl_file = tmp / "tpl.html"
            out_file = tmp / "out.html"
            tpl_file.write_text(f"<script>{seal.PLACEHOLDER}</script>", encoding="utf-8")

            for bad_json in ('{"latency": NaN}', '{"latency": Infinity}', '{"broken": '):
                vault_file = tmp / "bad.json"
                vault_file.write_text(bad_json, encoding="utf-8")
                with self.subTest(bad_json=bad_json):
                    proc = self._run_cli(
                        [
                            "--vault", str(vault_file),
                            "--template", str(tpl_file),
                            "--out", str(out_file),
                            "--user", "alice",
                            "--password", "valid-long-passphrase-123",
                        ]
                    )
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn("Invalid vault JSON", proc.stderr)
                    self.assertFalse(out_file.exists())

    def test_missing_vault_or_template_fails_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            vault_file = tmp / "vault.json"
            vault_file.write_text("{}", encoding="utf-8")

            p1 = self._run_cli(["--vault", str(tmp / "missing.json"), "--template", str(TEMPLATE_PATH), "--out", str(tmp / "o.html")])
            self.assertEqual(p1.returncode, 1)
            self.assertIn("Vault file not found", p1.stderr)

            p2 = self._run_cli(["--vault", str(vault_file), "--template", str(tmp / "missing.html"), "--out", str(tmp / "o.html")])
            self.assertEqual(p2.returncode, 1)
            self.assertIn("Template file not found", p2.stderr)

    def test_leak_audit_catches_raw_urlencoded_and_base64_leaks(self) -> None:
        secret = "SuperSecretToken!#98765"
        quoted = urllib.parse.quote(secret, safe="")
        encoded = base64.b64encode(secret.encode("utf-8")).decode("ascii")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            vault_file = tmp / "vault.json"
            vault_file.write_text(json.dumps({"api_token": secret}), encoding="utf-8")

            for kind, leaked_str in [("raw", secret), ("urlencoded", quoted), ("base64", encoded)]:
                tpl_file = tmp / f"tpl_{kind}.html"
                out_file = tmp / f"out_{kind}.html"
                tpl_file.write_text(
                    f"<html><body>{leaked_str}</body><script>{seal.PLACEHOLDER}</script></html>",
                    encoding="utf-8",
                )
                with self.subTest(kind=kind):
                    proc = self._run_cli(
                        [
                            "--vault", str(vault_file),
                            "--template", str(tpl_file),
                            "--out", str(out_file),
                            "--user", "alice",
                            "--password", "Another-Valid-Passphrase-999",
                        ]
                    )
                    self.assertEqual(proc.returncode, 2)
                    self.assertIn("LEAK AUDIT FAILED", proc.stderr)
                    self.assertFalse(out_file.exists())

    def test_sensitive_token_extractor_edge_cases(self) -> None:
        vault = {
            "note": "node_203.0.113.42 connected",
            "uri": "hysteria2://user%21name:pass%40word99@198.51.100.7:443/?auth=TokenSecret99",
            "qr": {"d": "M0 0h1v1 203.0.113.99"},  # qr paths intentionally skipped
        }
        tokens = seal.collect_sensitive_tokens(vault)
        self.assertIn("203.0.113.42", tokens)
        self.assertIn("198.51.100.7", tokens)
        self.assertIn("pass@word99", tokens)
        self.assertIn("pass%40word99", tokens)
        self.assertIn("TokenSecret99", tokens)
        self.assertNotIn("203.0.113.99", tokens)

    def test_atomic_write_preserves_existing_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "index.html"
            out_file.write_text("old", encoding="utf-8")
            os.chmod(out_file, 0o640)
            seal.atomic_write_text(out_file, "new-content")
            self.assertEqual(out_file.read_text(encoding="utf-8"), "new-content")
            self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o640)

    def test_repeated_seals_never_reuse_salt_or_iv(self) -> None:
        payload = {"same": "payload"}
        env1, _ = seal.encrypt_vault(payload, "alice", "consistent-passphrase-1234")
        env2, _ = seal.encrypt_vault(payload, "alice", "consistent-passphrase-1234")
        self.assertNotEqual(env1["salt"], env2["salt"])
        self.assertNotEqual(env1["iv"], env2["iv"])
        self.assertNotEqual(env1["ct"], env2["ct"])


if __name__ == "__main__":
    unittest.main()
