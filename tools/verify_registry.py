#!/usr/bin/env python3
"""PR and pre-publish integrity checks for ext.pub-registry."""

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import os
import pathlib
import re
import subprocess
import sys
import time
from typing import NoReturn
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
PUB = ROOT / "pub"
DEFAULT_CHANNEL_FILE = ROOT / "policy" / "default-channel"

TOKEN_SCAN_RE = re.compile(
    r'([a-zA-Z_][a-zA-Z0-9_.-]*)=("(?:\\.|[^"\\])*"|[^\s\[]+)'
    r'|"(?:\\.|[^"\\])*"'
    r"|(\[|->)"
    r"|(?:(?!->)[^\s\"\[])+"
)
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

MANIFEST_SUBDIRS = ("extbit", "apps", "shells", "fonts")
VALID_KINDS = {"native", "shell", "font"}

APP_QUORUM_PTR_RE = re.compile(r"^pub/apps/[^/]+/quorum\.pui$")
APP_QUORUM_ARC_RE = re.compile(r"^pub/apps/[^/]+/quorum/\d+\.pui$")

IMMUTABLE_PATTERNS = (
    re.compile(r"^pub/trust/\d+\.pui$"),
    APP_QUORUM_ARC_RE,
    re.compile(r"^pub/extbit/[^/]+\.pui$"),
    re.compile(r"^pub/apps/[^/]+/(?!quorum\.pui$)[^/]+\.pui$"),
    re.compile(r"^pub/shells/[^/]+/[^/]+\.pui$"),
    re.compile(r"^pub/fonts/[^/]+/[^/]+\.pui$"),
)
PACKAGE_MANIFEST_PATTERNS = IMMUTABLE_PATTERNS[2:]

FORBIDDEN_SUFFIXES = (
    ".bz2", ".dmg", ".gz", ".pkg", ".tar", ".tar.gz", ".tar.xz", ".tgz", ".xz", ".zip", ".zst",
    ".wasm", ".puib", ".ttf", ".otf", ".ttc", ".woff", ".woff2",
    ".key", ".keys", ".pem", ".sec", ".seed", ".env", ".ds_store",
)

PRIVATE_PEER_RE = re.compile(
    r"(localhost|(^|[^0-9])(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)|/ip6/(::1|fe80:|fc|fd))",
    re.IGNORECASE,
)


def fail(msg: str) -> NoReturn:
    print(f"[ERROR] {msg}", file=sys.stderr)
    sys.exit(1)


def unquote_attr(raw_val: str) -> str:
    if len(raw_val) >= 2 and raw_val.startswith('"') and raw_val.endswith('"'):
        return raw_val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return raw_val


def parse_attrs(line: str) -> dict[str, str]:
    """Extracts directive key=value attributes while ignoring trailing [...] prose and -> actions."""
    out: dict[str, str] = {}
    for m in TOKEN_SCAN_RE.finditer(line):
        if m.group(3):
            break
        key = m.group(1)
        if key:
            out.setdefault(key, unquote_attr(m.group(2)))
    return out


def parse_nonneg_int(val: str | None) -> int | None:
    if val is None or not val.isdigit():
        return None
    return int(val)


def parse_iso_utc(val: str | None, ctx: str) -> dt.datetime:
    if not val:
        fail(f"{ctx}: missing ISO-8601 timestamp")
    try:
        parsed = dt.datetime.fromisoformat(val.replace("Z", "+00:00"))
    except ValueError:
        fail(f"{ctx}: malformed ISO-8601 timestamp '{val}'")
    if parsed.tzinfo is None:
        fail(f"{ctx}: timestamp '{val}' must include UTC timezone ('Z')")
    return parsed


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_nonzero_hex(val: str, expected_len: int | None = None) -> bool:
    if not val or not HEX_RE.match(val):
        return False
    if expected_len is not None and len(val) != expected_len:
        return False
    return set(val) != {"0"}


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
    if role.lower() != expected_role.lower():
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
        if s == "@seals" or s.startswith("@seals "):
            break
        if s.startswith(f"{tag} "):
            seq_val = parse_nonneg_int(parse_attrs(s).get("seq"))
            if seq_val is not None and seq_val >= 1:
                return seq_val
    fail(f"Missing or invalid {tag} seq=... header")


def git_read_at_ref(ref: str, rel_path: str) -> str | None:
    res = subprocess.run(
        ["git", "show", f"{ref}:{rel_path}"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    return res.stdout if res.returncode == 0 else None


def git_read_bytes_at_ref(ref: str, rel_path: str) -> bytes | None:
    res = subprocess.run(
        ["git", "show", f"{ref}:{rel_path}"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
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


def resolve_merge_base(base_ref: str) -> str:
    res = subprocess.run(
        ["git", "merge-base", base_ref, "HEAD"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    mb = res.stdout.strip()
    return mb if (res.returncode == 0 and mb) else base_ref


def collect_diff_entries(base_ref: str) -> tuple[str, list[tuple[str, str]]]:
    """Diffs merge-base(base_ref, HEAD) against the working tree + untracked files."""
    mb = resolve_merge_base(base_ref)
    entries: dict[str, str] = {}

    diff_out = subprocess.check_output(
        ["git", "diff", "-z", "--no-renames", "--name-status", mb, "--"],
        cwd=ROOT,
    )
    toks = diff_out.decode("utf-8", errors="surrogateescape").split("\0")
    i = 0
    while i + 1 < len(toks):
        st = toks[i]
        if not st:
            break
        if st.startswith(("R", "C")) and i + 2 < len(toks):
            rel = toks[i + 2]
            i += 3
        else:
            rel = toks[i + 1]
            i += 2
        if rel:
            entries[rel] = st[0]

    untracked_out = subprocess.check_output(
        ["git", "ls-files", "-z", "--others", "--exclude-standard"],
        cwd=ROOT,
    )
    for rel in untracked_out.decode("utf-8", errors="surrogateescape").split("\0"):
        if not rel:
            continue
        if entries.get(rel) == "D":
            if git_read_bytes_at_ref(mb, rel) == (ROOT / rel).read_bytes():
                del entries[rel]
            else:
                entries[rel] = "M"
        else:
            entries[rel] = "A"

    return mb, sorted((st, rel) for rel, st in entries.items())


def check_pub_tree_hygiene() -> None:
    for p in sorted(PUB.rglob("*")):
        if not p.is_file():
            continue
        rel_path = p.relative_to(ROOT).as_posix()
        if rel_path.startswith(("pub/releases/", "pub/installers/")):
            fail(f"Binary directory path prohibited in Git: {rel_path}")
        if p.name.startswith("._") or rel_path.lower().endswith(FORBIDDEN_SUFFIXES):
            fail(f"Binary, secret, or OS sidecar file prohibited inside pub/: {rel_path}")


def check_immutability(base_ref: str) -> list[pathlib.Path]:
    mb, diff_entries = collect_diff_entries(base_ref)
    added_pkg_manifests: list[pathlib.Path] = []
    if not diff_entries:
        return added_pkg_manifests

    for status, rel_path in diff_entries:
        name = pathlib.PurePosixPath(rel_path).name

        if rel_path.startswith(("pub/releases/", "pub/installers/")):
            fail(f"Binary directory path prohibited in Git: {rel_path}")
        if status != "D" and (name.startswith("._") or rel_path.lower().endswith(FORBIDDEN_SUFFIXES)):
            fail(f"Binary, secret, or OS sidecar file prohibited in Git: {rel_path}")

        if any(p.match(rel_path) for p in IMMUTABLE_PATTERNS):
            if status != "A":
                fail(f"Immutable manifest modified or deleted ({status}): {rel_path}")
            if any(p.match(rel_path) for p in PACKAGE_MANIFEST_PATTERNS):
                added_pkg_manifests.append(ROOT / rel_path)

        # Modified trust.pui, apps/<name>/quorum.pui, or channel index.pui must strictly increment monotonic seq
        if (
            rel_path == "pub/trust.pui"
            or APP_QUORUM_PTR_RE.match(rel_path)
            or re.match(r"^pub/channels/[^/]+/index\.pui$", rel_path)
        ):
            if status == "D":
                fail(f"Required registry file deleted: {rel_path}")
            if status == "M":
                tag = "@trust" if rel_path == "pub/trust.pui" else ("@quorum" if APP_QUORUM_PTR_RE.match(rel_path) else "@registry")
                prev_txt = git_read_at_ref(mb, rel_path)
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
        if line == "@seals" or line.startswith("@seals "):
            break
        if line.startswith("@trust "):
            attrs = parse_attrs(line)
            seq_val = parse_nonneg_int(attrs.get("seq"))
            if seq_val is None or seq_val < 1:
                fail(f"pub/trust.pui: invalid or missing @trust seq='{attrs.get('seq')}'")
            trust_seq = seq_val
            exp = parse_iso_utc(attrs.get("expires"), "pub/trust.pui @trust")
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
                q_val = parse_nonneg_int(attrs.get("quorum", "2"))
                if q_val is None or q_val < 2:
                    fail(f"pub/trust.pui root quorum must be an integer >= 2 (got '{attrs.get('quorum')}')")
                root_quorum = q_val
        elif line.startswith("@key ") and not in_revoked:
            attrs = parse_attrs(line)
            pub = attrs.get("pub", "")
            expected_len = 96 if attrs.get("scheme", "").lower() == "bls12381" else 64
            if not is_nonzero_hex(pub, expected_len):
                fail(f"Active key {attrs.get('id')} in role '{cur_role}' has invalid or zeroed pubkey")
            if "expires" in attrs:
                exp = parse_iso_utc(attrs.get("expires"), f"pub/trust.pui @key {attrs.get('id')}")
                if exp <= now:
                    fail(f"Active key {attrs.get('id')} expired at {attrs['expires']}")
                if exp <= warn_cutoff:
                    print(f"[WARN] Key {attrs.get('id')} expires soon: {attrs['expires']}")

    verify_pui_seals_framing(trust_file, expected_role="root", min_seals=root_quorum)

    if trust_seq != int(latest_archive.stem):
        fail(f"trust.pui seq={trust_seq} mismatches {latest_archive.name}")
    return trust_seq


def _validate_quorum_file(
    q_path: pathlib.Path,
    active_root_ed25519: set[str],
    check_expiry: bool,
) -> int:
    q_hdr: dict[str, str] | None = None
    seen_kids: set[str] = set()
    seen_pubs: set[str] = set()
    now_ts = int(time.time())

    for raw in q_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("@protoui"):
            continue
        if line.startswith("@quorum "):
            if q_hdr is not None:
                fail(f"{q_path}: multiple @quorum headers prohibited")
            q_hdr = parse_attrs(line)
        elif line.startswith("@member ") and q_hdr is not None:
            if not raw[:1].isspace():
                fail(f"{q_path}: @member must be indented under @quorum")
            a = parse_attrs(line)
            kid = a.get("kid", "")
            pub = a.get("pub", "")
            if pub.startswith("ed25519:"):
                pub = pub[8:]
            x25519 = a.get("x25519", "")
            peer = a.get("peer", "")
            if not kid or kid in seen_kids:
                fail(f"{q_path}: missing or duplicate @member kid='{kid}'")
            if not is_nonzero_hex(pub, 64) or pub.lower() in seen_pubs:
                fail(f"{q_path}: invalid or duplicate @member pubkey on kid='{kid}'")
            if x25519 and not is_nonzero_hex(x25519, 64):
                fail(f"{q_path}: invalid @member x25519 pubkey on kid='{kid}'")
            if peer and PRIVATE_PEER_RE.search(peer):
                fail(f"{q_path}: private or loopback peer hint '{peer}' prohibited in public registry")
            seen_kids.add(kid)
            seen_pubs.add(pub.lower())
        else:
            fail(f"{q_path}: unexpected directive: {line}")

    if q_hdr is None:
        fail(f"{q_path}: missing @quorum header")

    seq_val = parse_nonneg_int(q_hdr.get("seq"))
    thr_val = parse_nonneg_int(q_hdr.get("threshold"))
    iss_val = parse_nonneg_int(q_hdr.get("issued"))
    exp_val = parse_nonneg_int(q_hdr.get("expires", "0"))
    root_id = q_hdr.get("root", "")
    sig_hex = q_hdr.get("sig", "")

    if seq_val is None or seq_val < 1:
        fail(f"{q_path}: invalid @quorum seq='{q_hdr.get('seq')}'")
    if thr_val is None or thr_val < 1 or thr_val > len(seen_kids):
        fail(f"{q_path}: invalid threshold={q_hdr.get('threshold')} for {len(seen_kids)} member(s)")
    if iss_val is None or iss_val < 1 or exp_val is None:
        fail(f"{q_path}: invalid issued/expires timestamps")
    if check_expiry and exp_val != 0 and exp_val <= now_ts:
        fail(f"{q_path}: @quorum expired at {exp_val}")
    if root_id not in active_root_ed25519:
        fail(f"{q_path}: root='{root_id}' is not an active Ed25519 Tier-0 root in pub/trust.pui")
    if not is_nonzero_hex(sig_hex, 128):
        fail(f"{q_path}: invalid or zeroed @quorum signature")
    return seq_val


def check_app_quorums() -> None:
    apps_dir = PUB / "apps"
    if not apps_dir.is_dir():
        return

    active_root_ed25519: set[str] = set()
    for trust_cand in (PUB / "trust.pui", PUB / "trust" / "1.pui"):
        if not trust_cand.exists():
            continue
        in_root = False
        for raw in trust_cand.read_text(encoding="utf-8").splitlines():
            s = raw.strip()
            if s == "@seals" or s.startswith("@seals "):
                break
            if s.startswith("@role "):
                in_root = parse_attrs(s).get("name") == "root"
            elif s.startswith("@revoked"):
                in_root = False
            elif in_root and s.startswith("@key "):
                a = parse_attrs(s)
                if (
                    a.get("scheme", "").lower() == "ed25519"
                    and a.get("status", "") != "revoked"
                    and a.get("revoked", "") != "true"
                    and is_nonzero_hex(a.get("pub", ""), 64)
                ):
                    active_root_ed25519.add(a.get("id", ""))

    for app_dir in sorted(p for p in apps_dir.iterdir() if p.is_dir()):
        quorum_file = app_dir / "quorum.pui"
        quorum_dir = app_dir / "quorum"
        if not quorum_file.exists() and not quorum_dir.exists():
            continue
        rel_app = app_dir.relative_to(ROOT).as_posix()
        if quorum_dir.exists() and not quorum_file.exists():
            fail(f"Missing {rel_app}/quorum.pui alongside {rel_app}/quorum/")
        if not quorum_dir.is_dir():
            fail(f"No archived {rel_app}/quorum/<seq>.pui found alongside {rel_app}/quorum.pui")

        archive_files = [p for p in quorum_dir.rglob("*") if p.is_file()]
        for p in archive_files:
            if p.parent != quorum_dir or p.suffix != ".pui" or not p.stem.isdigit():
                fail(f"Invalid quorum archive path inside {rel_app}/quorum/: {p.relative_to(ROOT).as_posix()}")

        archives = sorted(archive_files, key=lambda p: int(p.stem))
        if not archives:
            fail(f"No archived {rel_app}/quorum/<seq>.pui found alongside {rel_app}/quorum.pui")

        for idx, arc in enumerate(archives, start=1):
            if int(arc.stem) != idx:
                fail(f"Non-contiguous quorum archive filename in {rel_app}/quorum/: {arc.name} (expected {idx}.pui)")
            arc_seq = _validate_quorum_file(arc, active_root_ed25519, check_expiry=False)
            if arc_seq != idx:
                fail(f"{arc}: @quorum seq={arc_seq} mismatches filename {arc.name}")

        latest_archive = archives[-1]
        if quorum_file.read_bytes() != latest_archive.read_bytes():
            fail(f"{rel_app}/quorum.pui does not match latest archive {latest_archive.name}")
        quorum_seq = _validate_quorum_file(quorum_file, active_root_ed25519, check_expiry=True)
        if quorum_seq != int(latest_archive.stem):
            fail(f"{rel_app}/quorum.pui seq={quorum_seq} mismatches {latest_archive.name}")


def is_app_quorum_path(mf: pathlib.Path) -> bool:
    rel_parts = mf.relative_to(PUB).parts
    return len(rel_parts) >= 3 and rel_parts[0] == "apps" and rel_parts[2] in ("quorum.pui", "quorum")


def check_install_script() -> None:
    script = PUB / "install"
    digest_file = PUB / "install.sha256"
    if not script.exists() or not digest_file.exists():
        fail("Missing pub/install or pub/install.sha256")
    if (PUB / "install.sh").exists() or (PUB / "install.sh.sha256").exists():
        fail("Legacy pub/install.sh must not be committed in git (use pub/install)")
    parts = digest_file.read_text(encoding="utf-8").strip().split()
    if not parts:
        fail("pub/install.sha256 is empty")
    expected = parts[0].lower()
    actual = sha256_file(script)
    if expected != actual:
        fail(f"install.sha256 mismatch: expected {expected}, actual {actual}")
    if os.path.exists("/bin/sh"):
        res = subprocess.run(["/bin/sh", "-n", str(script)], capture_output=True, text=True)
        if res.returncode != 0:
            fail(f"pub/install failed POSIX shell syntax check: {res.stderr.strip()}")


def check_package_manifests_static() -> tuple[list[pathlib.Path], dict[str, dict[str, str]]]:
    manifests: list[pathlib.Path] = []
    manifest_meta: dict[str, dict[str, str]] = {}

    for sub in MANIFEST_SUBDIRS:
        base = PUB / sub
        if not base.is_dir():
            continue
        for mf in sorted(base.rglob("*.pui")):
            if is_app_quorum_path(mf):
                continue
            verify_pui_seals_framing(mf, expected_role="release", min_seals=1)

            pkg_id = ""
            pkg_ver = ""
            pkg_kind = "native"
            saw_target = False
            populated_targets: list[dict[str, int | str]] = []
            cur_tgt: dict[str, int | str] | None = None
            cur_ind = -1

            for raw in mf.read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line == "@seals" or line.startswith("@seals "):
                    break

                ind = len(raw) - len(raw.lstrip(" \t"))
                if cur_tgt is not None and ind <= cur_ind and not line.startswith("@seal "):
                    cur_tgt = None
                    cur_ind = -1

                if line.startswith("@package "):
                    p_attrs = parse_attrs(line)
                    pkg_id = p_attrs.get("id", "")
                    pkg_ver = p_attrs.get("version", "")
                    pkg_kind = p_attrs.get("kind", "native")
                elif line.startswith("@target ") or line.startswith("@fetch "):
                    saw_target = True
                    attrs = parse_attrs(line)
                    tag = line.split(None, 1)[0]
                    triple = attrs.get("triple", tag)
                    url = attrs.get("url", "")
                    sha = attrs.get("sha256", "").lower()
                    size = parse_nonneg_int(attrs.get("size"))

                    if not url or not sha or len(sha) != 64 or not HEX_RE.match(sha) or size is None:
                        fail(f"{mf}: malformed @target/@fetch attributes: {line}")
                    if url.startswith("http://") or "localhost" in url or "127.0.0.1" in url:
                        fail(f"{mf}: prohibited cleartext or localhost artifact url '{url}'")

                    is_zero_sha = set(sha) == {"0"}
                    if size == 0 and is_zero_sha:
                        if sub in ("shells", "fonts"):
                            fail(f"{mf}: zero-hash placeholder target prohibited in pub/{sub}/")
                        cur_tgt = None
                        cur_ind = -1
                        continue
                    if size == 0 or is_zero_sha:
                        fail(f"{mf}: inconsistent partial zero-placeholder target (size={size}, sha256={sha[:16]}...)")

                    cur_tgt = {"triple": triple, "seals": 0}
                    cur_ind = ind
                    populated_targets.append(cur_tgt)
                elif line.startswith("@seal ") and cur_tgt is not None and ind > cur_ind:
                    s_attrs = parse_attrs(line)
                    key_id = s_attrs.get("key", "")
                    scheme = s_attrs.get("scheme", "").lower()
                    sig = s_attrs.get("sig", "")
                    exp_sig_len = 192 if scheme in ("bls12381", "bls12381-agg") else 128
                    if not key_id or not scheme or not is_nonzero_hex(sig, exp_sig_len):
                        fail(f"{mf}: invalid or zeroed target @seal signature on '{cur_tgt['triple']}'")
                    cur_tgt["seals"] = int(cur_tgt["seals"]) + 1

            if not pkg_id or not pkg_ver:
                fail(f"{mf}: missing @package id or version header")
            if pkg_ver != mf.stem:
                fail(f"{mf}: @package version='{pkg_ver}' does not match filename '{mf.name}'")
            if pkg_kind not in VALID_KINDS:
                fail(f"{mf}: unsupported @package kind='{pkg_kind}'")
            if sub == "extbit" and (pkg_id != "extbit" or pkg_kind != "native"):
                fail(f"{mf}: expected @package id=extbit kind=native (got id='{pkg_id}', kind='{pkg_kind}')")
            if sub == "apps" and pkg_kind != "native":
                fail(f"{mf}: expected @package kind=native in pub/apps/ (got '{pkg_kind}')")
            if sub == "shells" and pkg_kind != "shell":
                fail(f"{mf}: expected @package kind=shell in pub/shells/ (got '{pkg_kind}')")
            if sub == "fonts" and pkg_kind != "font":
                fail(f"{mf}: expected @package kind=font in pub/fonts/ (got '{pkg_kind}')")

            if not saw_target or not populated_targets:
                fail(f"{mf}: contains zero populated @target/@fetch artifacts")
            for t in populated_targets:
                if int(t["seals"]) < 1:
                    fail(f"{mf}: populated target '{t['triple']}' is missing a child @seal signature")

            rel_mf = mf.relative_to(PUB).as_posix()
            manifest_meta[rel_mf] = {
                "id": pkg_id,
                "version": pkg_ver,
                "kind": pkg_kind,
                "sha256": sha256_file(mf),
            }
            manifests.append(mf)

    return manifests, manifest_meta


def check_channel_indexes(
    expected_trust_seq: int, manifest_meta: dict[str, dict[str, str]]
) -> list[pathlib.Path]:
    now = dt.datetime.now(dt.timezone.utc)
    channel_indexes = sorted((PUB / "channels").glob("*/index.pui"))
    if not channel_indexes:
        fail("No pub/channels/*/index.pui files found")
    active_rel_manifests: set[str] = set()

    for index_path in channel_indexes:
        ch_dir = index_path.parent.name
        verify_pui_seals_framing(index_path, expected_role="index", min_seals=1)

        seen_header = False
        seen_mirror = False
        in_boot = False
        boot_ind = -1
        boot_items: list[tuple[str, str]] = []
        catalog_vers: dict[str, str] = {}
        cur_pkg: dict[str, str] | None = None
        cur_pkg_ind = -1

        for raw in index_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line == "@seals" or line.startswith("@seals "):
                break

            ind = len(raw) - len(raw.lstrip(" \t"))
            tag = line.split(None, 1)[0]

            if in_boot and ind <= boot_ind and tag != "@bootstrap":
                in_boot = False
            if cur_pkg is not None and ind <= cur_pkg_ind and tag != "@pkg":
                fail(f"{index_path}: @pkg id='{cur_pkg['id']}' missing child @manifest directive")

            if tag == "@registry":
                seen_header = True
                attrs = parse_attrs(line)
                if attrs.get("channel") != ch_dir:
                    fail(f"{index_path}: channel='{attrs.get('channel')}' != directory '{ch_dir}'")
                seq_val = parse_nonneg_int(attrs.get("seq"))
                if seq_val is None or seq_val < 1:
                    fail(f"{index_path}: invalid seq='{attrs.get('seq')}'")
                t_seq_val = parse_nonneg_int(attrs.get("trust_seq"))
                if t_seq_val != expected_trust_seq:
                    fail(f"{index_path}: trust_seq={attrs.get('trust_seq')} != {expected_trust_seq}")
                exp = parse_iso_utc(attrs.get("expires"), f"{index_path} @registry")
                if exp <= now:
                    fail(f"{index_path}: expired at {attrs['expires']}")
            elif tag == "@mirror":
                attrs = parse_attrs(line)
                murl = attrs.get("url", "")
                if not murl.startswith("https://") or "localhost" in murl or "127.0.0.1" in murl:
                    fail(f"{index_path}: @mirror must use public https:// URL (got '{murl}')")
                seen_mirror = True
            elif tag == "@bootstrap":
                in_boot = True
                boot_ind = ind
            elif in_boot and tag == "@item":
                attrs = parse_attrs(line)
                if attrs.get("required", "false").lower() == "true":
                    boot_items.append((attrs.get("id", ""), attrs.get("version", "")))
            elif tag == "@pkg":
                if cur_pkg is not None:
                    fail(f"{index_path}: @pkg id='{cur_pkg['id']}' missing child @manifest directive")
                attrs = parse_attrs(line)
                pid = attrs.get("id", "")
                pver = attrs.get("version", "")
                pkind = attrs.get("kind", "native")
                if not pid or not pver:
                    fail(f"{index_path}: @pkg missing id or version: {line}")
                if pkind not in VALID_KINDS:
                    fail(f"{index_path}: @pkg '{pid}' has unsupported kind='{pkind}'")
                if pid in catalog_vers:
                    fail(f"{index_path}: duplicate @pkg id='{pid}'")
                cur_pkg = {"id": pid, "version": pver, "kind": pkind}
                cur_pkg_ind = ind
            elif tag == "@manifest" and cur_pkg is not None and ind > cur_pkg_ind:
                attrs = parse_attrs(line)
                rel_url = attrs.get("url", "").lstrip("/")
                expected_sha = attrs.get("sha256", "").lower()
                if not rel_url or not is_nonzero_hex(expected_sha, 64):
                    fail(f"{index_path}: invalid or zeroed @manifest entry: {line}")

                target = PUB / rel_url
                if not target.exists():
                    fail(f"{index_path}: missing referenced manifest pub/{rel_url}")
                active_rel_manifests.add(rel_url)

                mm = manifest_meta.get(rel_url)
                actual_sha = mm["sha256"] if mm is not None else sha256_file(target)
                if actual_sha != expected_sha:
                    fail(
                        f"{index_path}: sha256 mismatch for {rel_url} "
                        f"(index={expected_sha}, file={actual_sha})"
                    )
                if mm is not None:
                    if mm["id"] != cur_pkg["id"] or mm["version"] != cur_pkg["version"]:
                        fail(
                            f"{index_path}: @pkg ({cur_pkg['id']} v{cur_pkg['version']}) mismatches "
                            f"pub/{rel_url} (@package {mm['id']} v{mm['version']})"
                        )
                    if mm["kind"] != cur_pkg["kind"]:
                        fail(
                            f"{index_path}: @pkg '{cur_pkg['id']}' kind='{cur_pkg['kind']}' mismatches "
                            f"pub/{rel_url} kind='{mm['kind']}'"
                        )

                catalog_vers[cur_pkg["id"]] = cur_pkg["version"]
                cur_pkg = None
                cur_pkg_ind = -1

        if not seen_header or not seen_mirror:
            fail(f"{index_path}: missing @registry header or @mirror directive")
        if cur_pkg is not None:
            fail(f"{index_path}: @pkg id='{cur_pkg['id']}' missing child @manifest directive")

        for bid, bver in boot_items:
            if not bid or bid not in catalog_vers:
                fail(f"{index_path}: required @bootstrap item '{bid}' missing from @catalog")
            if bver and catalog_vers[bid] != bver:
                fail(
                    f"{index_path}: @bootstrap item '{bid}' version='{bver}' "
                    f"mismatches @catalog version='{catalog_vers[bid]}'"
                )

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
    return [PUB / rel for rel in sorted(active_rel_manifests)]


def check_remote_artifacts(
    manifests: list[pathlib.Path],
    base_url: str,
    mode: str = "full",
) -> None:
    verified_urls: dict[str, tuple[int, str]] = {}
    pending_downloads: list[tuple[str, int, str]] = []

    for mf in manifests:
        has_targets = False
        saw_populated = False
        rel_sub = mf.relative_to(PUB).parts[0] if mf.is_relative_to(PUB) else ""

        for raw in mf.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if line == "@seals" or line.startswith("@seals "):
                break
            if not (line.startswith("@target ") or line.startswith("@fetch ")):
                continue
            has_targets = True
            attrs = parse_attrs(line)
            url = attrs.get("url", "")
            sha = attrs.get("sha256", "").lower()
            size = parse_nonneg_int(attrs.get("size"))

            if not url or not sha or len(sha) != 64 or not HEX_RE.match(sha) or size is None:
                fail(f"{mf}: @target/@fetch has malformed url, size, or sha256: {line}")

            is_zero_sha = set(sha) == {"0"}
            if size == 0 and is_zero_sha:
                if rel_sub in ("shells", "fonts"):
                    fail(f"{mf}: zero-hash placeholder target prohibited in pub/{rel_sub}/")
                continue
            if size <= 0 or is_zero_sha:
                fail(f"{mf}: partial zero-placeholder target cannot be published: {line}")
            if url.startswith("http://") or "localhost" in url or "127.0.0.1" in url:
                fail(f"{mf}: invalid non-HTTPS artifact url: {url}")

            full_url = url if url.startswith("https://") else f"{base_url.rstrip('/')}/{url.lstrip('/')}"
            if full_url in verified_urls:
                prev_sz, prev_sha = verified_urls[full_url]
                if prev_sz != size or prev_sha != sha:
                    fail(f"{mf}: conflicting size/sha256 for {full_url}")
                saw_populated = True
                continue

            verified_urls[full_url] = (size, sha)
            pending_downloads.append((full_url, size, sha))
            saw_populated = True

        if has_targets and not saw_populated:
            fail(f"{mf}: contains zero populated @target/@fetch artifacts")

    def verify_one(item: tuple[str, int, str]) -> str | None:
        full_url, size, sha = item
        label = " (HEAD)" if mode == "head" else ""
        print(f"[INFO] Verifying remote artifact{label}: {full_url}", flush=True)
        last_err = ""
        for attempt in range(3):
            req = urllib.request.Request(
                full_url,
                method="HEAD" if mode == "head" else "GET",
                headers={"User-Agent": "extpub-ci-verifier/0.1", "Accept-Encoding": "identity"},
            )
            try:
                with urllib.request.urlopen(req, timeout=30 if mode == "head" else 120) as resp:
                    if resp.status != 200:
                        last_err = f"{full_url} returned HTTP {resp.status}"
                    elif mode == "head":
                        cl = resp.headers.get("Content-Length")
                        if cl is not None and cl.isdigit() and int(cl) != size:
                            return f"{full_url} Content-Length mismatch: manifest={size}, remote={cl}"
                        return None
                    else:
                        h = hashlib.sha256()
                        total = 0
                        while chunk := resp.read(1024 * 256):
                            h.update(chunk)
                            total += len(chunk)
                        if total != size:
                            return f"{full_url} size mismatch: manifest={size}, remote={total}"
                        if h.hexdigest() != sha:
                            return f"{full_url} sha256 mismatch: manifest={sha}, remote={h.hexdigest()}"
                        return None
            except Exception as exc:
                last_err = f"{full_url} unreachable: {exc}"
            if attempt < 2:
                time.sleep(1.0)
        return last_err

    if pending_downloads:
        workers = min(12 if mode == "head" else 6, len(pending_downloads))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            errors = [e for e in pool.map(verify_one, pending_downloads) if e]
        if errors:
            fail("Remote artifact verification failed:\n  " + "\n  ".join(errors))


def maybe_run_native_verifier() -> None:
    verifier = os.environ.get("PUI_VERIFY_BIN", "").strip()
    if not verifier:
        return
    if pathlib.Path(verifier).name == "pkgseal":
        trust = str(PUB / "trust.pui")
        subprocess.check_call([verifier, "verify", trust])
        for sub in MANIFEST_SUBDIRS:
            base = PUB / sub
            if base.is_dir():
                for mf in sorted(base.rglob("*.pui")):
                    if is_app_quorum_path(mf):
                        continue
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
    ap.add_argument(
        "--remote-scope",
        choices=("auto", "added", "active", "all"),
        default="auto",
        help="Manifest scope for --check-remote (auto: 'added' with --base-ref, else 'active')",
    )
    ap.add_argument(
        "--remote-mode",
        choices=("full", "head"),
        default="full",
        help="Remote verification method: 'full' (GET + SHA-256) or 'head' (HTTP 200 + Content-Length)",
    )
    ap.add_argument("--origin-url", default="https://ext.pub", help="Primary artifact origin")
    args = ap.parse_args()

    if not PUB.exists():
        base_had_pub = bool(args.base_ref and git_tree_has_pub(args.base_ref))
        if not base_had_pub and not git_tree_has_pub("HEAD"):
            print("[OK] Scaffold verified (pub/ not yet populated in initial commit).")
            return
        fail("Missing pub/ directory")

    check_pub_tree_hygiene()

    added: list[pathlib.Path] = []
    if args.base_ref:
        added = check_immutability(args.base_ref)

    trust_seq = check_trust_and_expiry()
    check_app_quorums()
    check_install_script()
    all_manifests, manifest_meta = check_package_manifests_static()
    active_manifests = check_channel_indexes(trust_seq, manifest_meta)

    if args.check_remote:
        scope = args.remote_scope
        if scope == "auto":
            scope = "added" if args.base_ref else "active"
        if scope == "added":
            if not args.base_ref:
                fail("--remote-scope=added requires --base-ref")
            targets = added
        elif scope == "active":
            targets = active_manifests
        else:
            targets = all_manifests

        if targets:
            check_remote_artifacts(targets, args.origin_url, mode=args.remote_mode)
        else:
            print(f"[INFO] Remote artifact check: 0 new manifests to verify (scope={scope}).")

    maybe_run_native_verifier()
    print("[OK] Registry verification passed.")


if __name__ == "__main__":
    main()
