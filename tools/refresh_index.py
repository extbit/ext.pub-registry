#!/usr/bin/env python3
"""Refreshes channel index seq/timestamps and invokes the Tier-3 @protoui:v1 signer."""

import datetime as dt
import os
import pathlib
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
PUB = ROOT / "pub"
DEFAULT_CHANNEL_FILE = ROOT / "policy" / "default-channel"

FRESHNESS_DAYS = {
    "alpha": 5,
    "beta": 7,
    "stable": 14,
}

SEQ_RE = re.compile(r"\bseq=(\d+)")
TRUST_SEQ_RE = re.compile(r"\btrust_seq=(\d+)")
UPDATED_RE = re.compile(r"\bupdated=[0-9T:\-]+Z")
EXPIRES_RE = re.compile(r"\bexpires=[0-9T:\-]+Z")


def read_trust_seq() -> int:
    for line in (PUB / "trust.pui").read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("@trust "):
            m = SEQ_RE.search(line)
            if m:
                return int(m.group(1))
    raise RuntimeError("Could not parse seq from pub/trust.pui")


def fetch_live_seq(channel: str, base_url: str) -> int:
    url = f"{base_url.rstrip('/')}/channels/{channel}/index.pui"
    req = urllib.request.Request(url, headers={"User-Agent": "extpub-ci-refresh/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            text = resp.read().decode("utf-8")
        for line in text.splitlines():
            if line.strip().startswith("@registry "):
                m = SEQ_RE.search(line)
                if m:
                    return int(m.group(1))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return 0
        raise
    return 0


def sign_index_file(index_path: pathlib.Path, key_id: str) -> None:
    sign_bin = os.environ.get("PUI_SIGN_BIN", "").strip()
    if not sign_bin:
        raise RuntimeError(
            "PUI_SIGN_BIN is not set. Point PUI_SIGN_BIN to your canonical @protoui:v1 AST signer "
            "(reads IDX_CI_01_SECRET_KEY from env and rewrites the @seals block in-place)."
        )
    subprocess.check_call([sign_bin, "--role", "index", "--key", key_id, str(index_path)])


def refresh_channel(channel_dir: pathlib.Path, trust_seq: int, base_url: str, key_id: str) -> None:
    channel = channel_dir.name
    index_path = channel_dir / "index.pui"
    if not index_path.exists():
        return

    days = FRESHNESS_DAYS.get(channel, 7)
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    exp = now + dt.timedelta(days=days)
    now_s = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    exp_s = exp.strftime("%Y-%m-%dT%H:%M:%SZ")

    lines = index_path.read_text(encoding="utf-8").splitlines()
    out_lines: list[str] = []
    updated_header = False

    for line in lines:
        if line.strip().startswith("@registry ") and not updated_header:
            local_m = SEQ_RE.search(line)
            local_seq = int(local_m.group(1)) if local_m else 0
            live_seq = fetch_live_seq(channel, base_url)
            next_seq = max(local_seq, live_seq) + 1

            line = SEQ_RE.sub(f"seq={next_seq}", line, count=1)
            if TRUST_SEQ_RE.search(line):
                line = TRUST_SEQ_RE.sub(f"trust_seq={trust_seq}", line, count=1)
            line = UPDATED_RE.sub(f"updated={now_s}", line, count=1)
            line = EXPIRES_RE.sub(f"expires={exp_s}", line, count=1)
            updated_header = True
            print(f"[INFO] {channel}: seq={next_seq} updated={now_s} expires={exp_s}")
        out_lines.append(line)

    index_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    sign_index_file(index_path, key_id)


def main() -> None:
    base_url = os.environ.get("EXTPUB_ORIGIN", "https://ext.pub")
    key_id = os.environ.get("IDX_KEY_ID", "idx-ci-01")
    trust_seq = read_trust_seq()

    for ch_dir in sorted((PUB / "channels").iterdir()):
        if ch_dir.is_dir():
            refresh_channel(ch_dir, trust_seq, base_url, key_id)

    default_ch = DEFAULT_CHANNEL_FILE.read_text(encoding="utf-8").strip()
    default_idx = PUB / "channels" / default_ch / "index.pui"
    if not default_idx.exists():
        print(f"[ERROR] Default channel index missing: {default_idx}", file=sys.stderr)
        sys.exit(1)

    shutil.copyfile(default_idx, PUB / "index.pui")
    print(f"[OK] Aliased pub/channels/{default_ch}/index.pui -> pub/index.pui")


if __name__ == "__main__":
    main()
