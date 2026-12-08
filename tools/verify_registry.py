#!/usr/bin/env python3
"""PR and pre-publish integrity checks for ext.pub-registry."""

import argparse
import datetime as dt
import hashlib
import os
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
PUB = ROOT / "pub"
DEFAULT_CHANNEL_FILE = ROOT / "policy" / "default-channel"

ATTR_RE = re.compile(r'\b([a-zA-Z0-9_]+)=("[^"]*"|\S+)')
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

IMMUTABLE_PATTERNS = (
    re.compile(r"^pub/trust/\d+\.pui$"),
    re.compile(r"^pub/extbit/[^/]+\.pui$"),
    re.compile(r"^pub/apps/[^/]+/[^/]+\.pui$"),
    re.compile(r"^pub/shells/[^/]+/[^/]+\.pui$"),
)
PACKAGE_MANIFEST_PATTERNS = IMMUTABLE_PATTERNS[1:]

FORBIDDEN_SUFFIXES = (
    ".dmg", ".pkg", ".tar", ".tar.gz", ".tgz", ".zip", ".wasm", ".puib",
    ".key", ".keys", ".pem", ".sec", ".seed", ".env", ".DS_Store",
)


def parse_attrs(line: str) -> dict[str, str]:
    # Ignore trailing ProtoUI inline prose spans (` [...]`) so prose never shadows tag attributes
    head = line.split(" [", 1)[0]
    out: dict[str, str] = {}
    for k, v in ATTR_RE.findall(head):
        out.setdefault(k, v.strip('"'))
    return out


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_nonzero_hex(val: str, expected_len: int | None = None) -> bool:
    if not val or not HEX_RE.match(val):
        return False
    if expected_len is not None and len(val) != expected_len:
        return False
    return set(val) != {"0"}


def fail(msg: str) -> None:
    print(f"[ERROR] {msg}", file=sys.stderr)
    sys.exit(1)


def verify_pui_seals_framing(
    path: pathlib.Path,
    expected_role: str,
    min_seals: int = 1,
) -> None:
    raw = path.read_bytes()
    if raw.startswith(b"@seals"):
        fail(f"{path}: empty payload before @seals")

    idx = raw.find(b"\n@seals")
    while idx != -1:
        after = idx + 7
        if after == len(raw) or raw[after : after + 1] in (b" ", b"\t", b"\r", b"\n"):
            break
        idx = raw.find(b"\n@seals", idx + 1)

    if idx == -1:
        fail(f"{path}: missing top-level @seals block")

    payload = raw[: idx + 1]
    tail_lines = raw[idx + 1 :].decode("utf-8").splitlines()
    if not tail_lines:
        fail(f"{path}: malformed @seals block")

    hdr_attrs = parse_attrs(tail_lines[0].strip())
    if hdr_attrs.get("digest", "sha256").lower() != "sha256":
        fail(f"{path}: unsupported @seals digest '{hdr_attrs.get('digest')}'")

    role = hdr_attrs.get("role", "")
    if role and role.lower() != expected_role.lower():
        fail(f"{path}: @seals role='{role}' does not match expected role '{expected_role}'")

    expected_payload_hex = hdr_attrs.get("payload", "").lower()
    if not is_nonzero_hex(expected_payload_hex, 64):
        fail(f"{path}: invalid or zeroed @seals payload sha256")

    actual_hex = hashlib.sha256(payload).hexdigest()
    if actual_hex != expected_payload_hex and b"\r\n" in payload:
        actual_hex = hashlib.sha256(payload.replace(b"\r\n", b"\n")).hexdigest()
    if actual_hex != expected_payload_hex:
        fail(f"{path}: @seals payload sha256 mismatch (header={expected_payload_hex}, actual={actual_hex})")

    seal_count = 0
    seen_keys: set[str] = set()
    for raw_ln in tail_lines[1:]:
        s = raw_ln.strip()
        if not s or s.startswith("#"):
            continue
        if not s.startswith("@seal ") or not raw_ln[:1].isspace():
            fail(f"{path}: unexpected directive inside/after @seals: {s}")
        s_attrs = parse_attrs(s)
        key_id = s_attrs.get("key", "")
        scheme = s_attrs.get("scheme", "").lower()
        sig = s_attrs.get("sig", "")
        expected_sig_len = 192 if scheme in ("bls12381", "bls12381-agg") else 128
        if not key_id or not scheme or not is_nonzero_hex(sig, expected_sig_len):
            fail(f"{path}: invalid or zeroed @seal signature on key='{key_id}'")
        if key_id not in seen_keys:
            seen_keys.add(key_id)
            seal_count += 1

    if seal_count < min_seals:
        fail(f"{path}: insufficient @seal signatures ({seal_count} < {min_seals})")


def extract_header_seq(text: str, tag: str) -> int:
    for line in text.splitlines():
        s = line.strip()
        if s.startswith(f"{tag} "):
            attrs = parse_attrs(s)
            if "seq" in attrs and attrs["seq"].isdigit():
                return int(attrs["seq"])
    fail(f"Missing {tag} seq=... header")
    return 0


def git_read_at_ref(ref: str, rel_path: str) -> str | None:
    res = subprocess.run(
        ["git", "show", f"{ref}:{rel_path}"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    return res.stdout if res.returncode == 0 else None


def git_tree_has_pub(ref: str) -> bool:
    res = subprocess.run(
        ["git", "ls-tree", "-d", ref, "pub"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    return res.returncode == 0 and bool(res.stdout.strip())


def check_immutability(base_ref: str) -> list[pathlib.Path]:
    cmd = ["git", "diff", "--no-renames", "--name-status", f"{base_ref}...HEAD"]
    out = subprocess.check_output(cmd, cwd=ROOT, text=True).strip()
    added_pkg_manifests: list[pathlib.Path] = []
    if not out:
        return added_pkg_manifests

    for line in out.splitlines():
        parts = line.split("\t")
        status, rel_path = parts[0], parts[-1]
        name = pathlib.PurePosixPath(rel_path).name

        if rel_path.startswith(("pub/releases/", "pub/installers/")):
            fail(f"Binary directory path prohibited in Git: {rel_path}")
        if status != "D" and (name.startswith("._") or rel_path.endswith(FORBIDDEN_SUFFIXES)):
            fail(f"Binary, secret, or OS sidecar file prohibited in Git: {rel_path}")

        if any(p.match(rel_path) for p in IMMUTABLE_PATTERNS):
            if status != "A":
                fail(f"Immutable manifest modified or deleted ({status}): {rel_path}")
            if any(p.match(rel_path) for p in PACKAGE_MANIFEST_PATTERNS):
                added_pkg_manifests.append(ROOT / rel_path)

        # Modified trust.pui or channel index.pui must strictly increment monotonic seq
        if rel_path == "pub/trust.pui" or re.match(r"^pub/channels/[^/]+/index\.pui$", rel_path):
            if status == "D":
                fail(f"Required registry file deleted: {rel_path}")
            if status == "M":
                tag = "@trust" if rel_path == "pub/trust.pui" else "@registry"
                prev_txt = git_read_at_ref(base_ref, rel_path)
                if prev_txt is not None:
                    old_seq = extract_header_seq(prev_txt, tag)
                    new_seq = extract_header_seq((ROOT / rel_path).read_text(encoding="utf-8"), tag)
                    if new_seq <= old_seq:
                        fail(f"{rel_path}: modified without incrementing seq ({new_seq} <= {old_seq})")

    return added_pkg_manifests


def check_trust_and_expiry() -> int:
    trust_file = PUB / "trust.pui"
    if not trust_file.exists():
        fail("Missing pub/trust.pui")

    archives = sorted(
        (PUB / "trust").glob("*.pui"),
        key=lambda p: int(p.stem) if p.stem.isdigit() else -1,
    )
    if not archives:
        fail("No archived pub/trust/<seq>.pui found")

    for idx, arc in enumerate(archives, start=1):
        if not arc.stem.isdigit() or int(arc.stem) != idx:
            fail(f"Non-contiguous trust archive filename: {arc.name} (expected {idx}.pui)")
        verify_pui_seals_framing(arc, expected_role="root", min_seals=2)

    latest_archive = archives[-1]
    if trust_file.read_bytes() != latest_archive.read_bytes():
        fail(f"pub/trust.pui does not match latest archive {latest_archive.name}")

    now = dt.datetime.now(dt.timezone.utc)
    warn_cutoff = now + dt.timedelta(days=21)
    trust_seq = 0
    root_quorum = 2
    cur_role = ""
    in_revoked = False

    for raw in trust_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("@trust "):
            attrs = parse_attrs(line)
            trust_seq = int(attrs["seq"])
            exp = dt.datetime.fromisoformat(attrs["expires"].replace("Z", "+00:00"))
            if exp <= now:
                fail(f"pub/trust.pui expired at {attrs['expires']}")
        elif line.startswith("@revoked"):
            in_revoked = True
            cur_role = ""
        elif line.startswith("@role "):
            in_revoked = False
            attrs = parse_attrs(line)
            cur_role = attrs.get("name", "")
            if cur_role == "root":
                root_quorum = int(attrs.get("quorum", "2"))
                if root_quorum < 2:
                    fail(f"pub/trust.pui root quorum must be at least 2 (got {root_quorum})")
        elif line.startswith("@seals"):
            in_revoked = False
            cur_role = ""
        elif line.startswith("@key ") and not in_revoked:
            attrs = parse_attrs(line)
            pub = attrs.get("pub", "")
            expected_len = 96 if attrs.get("scheme", "").lower() == "bls12381" else 64
            if not is_nonzero_hex(pub, expected_len):
                fail(f"Active key {attrs.get('id')} in role '{cur_role}' has invalid or zeroed pubkey")
            if "expires" in attrs:
                exp = dt.datetime.fromisoformat(attrs["expires"].replace("Z", "+00:00"))
                if exp <= now:
                    fail(f"Active key {attrs.get('id')} expired at {attrs['expires']}")
                if exp <= warn_cutoff:
                    print(f"[WARN] Key {attrs.get('id')} expires soon: {attrs['expires']}")

    verify_pui_seals_framing(trust_file, expected_role="root", min_seals=root_quorum)

    if trust_seq != int(latest_archive.stem):
        fail(f"trust.pui seq={trust_seq} mismatches {latest_archive.name}")
    return trust_seq


def check_install_script() -> None:
    script = PUB / "install"
    digest_file = PUB / "install.sha256"
    if not script.exists() or not digest_file.exists():
        fail("Missing pub/install or pub/install.sha256")
    if (PUB / "install.sh").exists() or (PUB / "install.sh.sha256").exists():
        fail("Legacy pub/install.sh must not be committed in git (use pub/install)")
    expected = digest_file.read_text(encoding="utf-8").strip().split()[0].lower()
    actual = sha256_file(script)
    if expected != actual:
        fail(f"install.sha256 mismatch: expected {expected}, actual {actual}")
    if os.path.exists("/bin/sh"):
        res = subprocess.run(["/bin/sh", "-n", str(script)], capture_output=True, text=True)
        if res.returncode != 0:
            fail(f"pub/install failed POSIX shell syntax check: {res.stderr.strip()}")


def check_package_manifests_static() -> list[pathlib.Path]:
    manifests: list[pathlib.Path] = []
    for sub in ("extbit", "apps", "shells"):
        base = PUB / sub
        if not base.is_dir():
            continue
        for mf in sorted(base.rglob("*.pui")):
            verify_pui_seals_framing(mf, expected_role="release", min_seals=1)
            populated_targets = 0
            saw_target = False
            for raw in mf.read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if not (line.startswith("@target ") or line.startswith("@fetch ")):
                    continue
                saw_target = True
                attrs = parse_attrs(line)
                url = attrs.get("url", "")
                sha = attrs.get("sha256", "").lower()
                size = int(attrs.get("size", "-1"))

                if not url or not sha or len(sha) != 64 or not HEX_RE.match(sha) or size < 0:
                    fail(f"{mf}: malformed @target/@fetch attributes: {line}")
                if url.startswith("http://") or "localhost" in url or "127.0.0.1" in url:
                    fail(f"{mf}: prohibited cleartext or localhost artifact url '{url}'")

                is_zero_sha = set(sha) == {"0"}
                if size == 0 and is_zero_sha:
                    continue
                if size == 0 or is_zero_sha:
                    fail(f"{mf}: inconsistent partial zero-placeholder target (size={size}, sha256={sha[:16]}...)")
                populated_targets += 1

            if not saw_target or populated_targets == 0:
                fail(f"{mf}: contains zero populated @target/@fetch artifacts")
            manifests.append(mf)
    return manifests


def check_channel_indexes(expected_trust_seq: int) -> None:
    now = dt.datetime.now(dt.timezone.utc)
    channel_indexes = sorted((PUB / "channels").glob("*/index.pui"))
    if not channel_indexes:
        fail("No pub/channels/*/index.pui files found")

    for index_path in channel_indexes:
        ch_dir = index_path.parent.name
        verify_pui_seals_framing(index_path, expected_role="index", min_seals=1)

        seen_header = False
        for raw in index_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if line.startswith("@registry "):
                seen_header = True
                attrs = parse_attrs(line)
                if attrs.get("channel") != ch_dir:
                    fail(f"{index_path}: channel='{attrs.get('channel')}' != directory '{ch_dir}'")
                if int(attrs.get("seq", "0")) < 1:
                    fail(f"{index_path}: invalid seq='{attrs.get('seq')}'")
                if int(attrs.get("trust_seq", "0")) != expected_trust_seq:
                    fail(f"{index_path}: trust_seq={attrs.get('trust_seq')} != {expected_trust_seq}")
                if "expires" not in attrs:
                    fail(f"{index_path}: missing expires=... timestamp")
                exp = dt.datetime.fromisoformat(attrs["expires"].replace("Z", "+00:00"))
                if exp <= now:
                    fail(f"{index_path}: expired at {attrs['expires']}")
            elif line.startswith("@mirror "):
                attrs = parse_attrs(line)
                murl = attrs.get("url", "")
                if not murl.startswith("https://") or "localhost" in murl or "127.0.0.1" in murl:
                    fail(f"{index_path}: @mirror must use public https:// URL (got '{murl}')")
            elif line.startswith("@manifest "):
                attrs = parse_attrs(line)
                rel_url = attrs.get("url", "").lstrip("/")
                expected_sha = attrs.get("sha256", "").lower()
                if not rel_url or not is_nonzero_hex(expected_sha, 64):
                    fail(f"{index_path}: invalid or zeroed @manifest entry: {line}")
                target = PUB / rel_url
                if not target.exists():
                    fail(f"{index_path}: missing referenced manifest pub/{rel_url}")
                actual_sha = sha256_file(target)
                if actual_sha != expected_sha:
                    fail(
                        f"{index_path}: sha256 mismatch for {rel_url} "
                        f"(index={expected_sha}, file={actual_sha})"
                    )
        if not seen_header:
            fail(f"{index_path}: missing @registry header")

    if not DEFAULT_CHANNEL_FILE.exists():
        fail("Missing policy/default-channel")
    default_ch = DEFAULT_CHANNEL_FILE.read_text(encoding="utf-8").strip()
    default_idx = PUB / "channels" / default_ch / "index.pui"
    root_idx = PUB / "index.pui"
    if not default_idx.exists():
        fail(f"Default channel index missing: {default_idx}")
    if not root_idx.exists():
        fail("Missing root alias pub/index.pui")
    if root_idx.read_bytes() != default_idx.read_bytes():
        fail(f"pub/index.pui does not match pub/channels/{default_ch}/index.pui")


def check_remote_artifacts(manifests: list[pathlib.Path], base_url: str) -> None:
    verified_urls: dict[str, tuple[int, str]] = {}

    for mf in manifests:
        has_targets = False
        verified_any = False
        for raw in mf.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not (line.startswith("@target ") or line.startswith("@fetch ")):
                continue
            has_targets = True
            attrs = parse_attrs(line)
            url = attrs.get("url", "")
            sha = attrs.get("sha256", "").lower()
            size = int(attrs.get("size", "-1"))

            if not url or not sha:
                fail(f"{mf}: @target/@fetch missing url or sha256")
            if size == 0 and set(sha) == {"0"}:
                continue
            if size <= 0 or set(sha) == {"0"}:
                fail(f"{mf}: partial zero-placeholder target cannot be published: {line}")
            if url.startswith("http://") or "localhost" in url or "127.0.0.1" in url:
                fail(f"{mf}: invalid non-HTTPS artifact url: {url}")

            full_url = url if url.startswith("https://") else f"{base_url.rstrip('/')}/{url.lstrip('/')}"
            if full_url in verified_urls:
                prev_sz, prev_sha = verified_urls[full_url]
                if prev_sz != size or prev_sha != sha:
                    fail(f"{mf}: conflicting size/sha256 for {full_url}")
                verified_any = True
                continue

            print(f"[INFO] Verifying remote artifact: {full_url}")
            h = hashlib.sha256()
            total = 0
            req = urllib.request.Request(full_url, headers={"User-Agent": "extpub-ci-verifier/0.1"})
            try:
                with urllib.request.urlopen(req, timeout=120) as resp:
                    if resp.status != 200:
                        fail(f"{full_url} returned HTTP {resp.status}")
                    while chunk := resp.read(1024 * 256):
                        h.update(chunk)
                        total += len(chunk)
            except urllib.error.URLError as exc:
                fail(f"{full_url} unreachable: {exc}")

            if total != size:
                fail(f"{full_url} size mismatch: manifest={size}, remote={total}")
            if h.hexdigest() != sha:
                fail(f"{full_url} sha256 mismatch: manifest={sha}, remote={h.hexdigest()}")

            verified_urls[full_url] = (total, h.hexdigest())
            verified_any = True

        if has_targets and not verified_any:
            fail(f"{mf}: contains zero populated @target/@fetch artifacts")


def maybe_run_native_verifier() -> None:
    verifier = os.environ.get("PUI_VERIFY_BIN", "").strip()
    if not verifier:
        return
    if pathlib.Path(verifier).name == "pkgseal":
        trust = str(PUB / "trust.pui")
        subprocess.check_call([verifier, "verify", trust])
        for sub in ("extbit", "apps", "shells"):
            base = PUB / sub
            if base.is_dir():
                for mf in sorted(base.rglob("*.pui")):
                    subprocess.check_call([verifier, "verify", str(mf), "--trust", trust])
        for idx in sorted((PUB / "channels").glob("*/index.pui")):
            subprocess.check_call([
                verifier, "verify", str(idx), "--trust", trust, "--channel", idx.parent.name
            ])
    else:
        subprocess.check_call([verifier, "--root", str(PUB)])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-ref", help="Git base ref for PR immutability diff (e.g., origin/main)")
    ap.add_argument("--check-remote", action="store_true", help="Verify remote GCS artifacts for new manifests")
    ap.add_argument("--origin-url", default="https://ext.pub", help="Primary artifact origin")
    args = ap.parse_args()

    if not PUB.exists():
        base_had_pub = bool(args.base_ref and git_tree_has_pub(args.base_ref))
        if not base_had_pub and not git_tree_has_pub("HEAD"):
            print("[OK] Scaffold verified (pub/ not yet populated in initial commit).")
            return
        fail("Missing pub/ directory")

    if any(PUB.rglob("._*")):
        fail("AppleDouble (._*) sidecar files detected inside pub/")

    added: list[pathlib.Path] = []
    if args.base_ref:
        added = check_immutability(args.base_ref)

    trust_seq = check_trust_and_expiry()
    check_install_script()
    all_manifests = check_package_manifests_static()
    check_channel_indexes(trust_seq)

    if args.check_remote:
        targets = added if args.base_ref else all_manifests
        if targets:
            check_remote_artifacts(targets, args.origin_url)

    maybe_run_native_verifier()
    print("[OK] Registry verification passed.")


if __name__ == "__main__":
    main()
