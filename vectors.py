"""Download and parse public cryptographic test vectors."""

import argparse
import hashlib
import json
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

SOURCES = {
    "gcmtestvectors.zip": (
        "https://csrc.nist.gov/CSRC/media/Projects/"
        "Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip"
    ),
    "shabytetestvectors.zip": (
        "https://csrc.nist.gov/CSRC/media/Projects/"
        "Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip"
    ),
    "test-vectors.csv": (
        "https://raw.githubusercontent.com/bitcoin/bips/master/bip-0340/test-vectors.csv"
    ),
}
RFC_URL = "https://www.rfc-editor.org/rfc/rfc7748.html"
GCM_ENCRYPT = "gcmEncryptExtIV128.rsp"
GCM_DECRYPT = "gcmDecrypt128.rsp"
SHA_SHORT = "SHA256ShortMsg.rsp"
SHA_LONG = "SHA256LongMsg.rsp"


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def archive_member(path, filename):
    with zipfile.ZipFile(path) as archive:
        matches = [
            name for name in archive.namelist()
            if Path(name).name.lower() == filename.lower()
        ]
        if len(matches) != 1:
            raise ValueError(f"{path.name}: expected one {filename}, got {len(matches)}")
        return archive.read(matches[0])


def obtain(data_dir, refresh=False):
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    for name, url in SOURCES.items():
        path = data_dir / name
        if path.exists() and not refresh:
            continue
        print(f"Downloading {name}", flush=True)
        request = urllib.request.Request(url, headers={"User-Agent": "crypto-vector-tests/1.0"})
        with urllib.request.urlopen(request, timeout=90) as response:
            data = response.read(50 * 1024 * 1024 + 1)
        if len(data) > 50 * 1024 * 1024:
            raise ValueError(f"{name}: download exceeds size limit")
        temp = path.with_suffix(path.suffix + ".part")
        try:
            temp.write_bytes(data)
            if name.endswith(".zip"):
                with zipfile.ZipFile(temp) as archive:
                    if archive.testzip() is not None:
                        raise ValueError(f"Invalid ZIP: {name}")
            elif b"verification result" not in data.splitlines()[0].lower():
                raise ValueError(f"Unexpected CSV header: {name}")
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)
        (data_dir / (name + ".download.json")).write_text(
            json.dumps({"url": url, "downloaded_utc": utc_now(),
                        "sha256": sha256(data)}, indent=2), encoding="utf-8"
        )


def source_manifest(data_dir):
    data_dir = Path(data_dir)
    records = []
    for name, url in SOURCES.items():
        path = data_dir / name
        digest = sha256(path.read_bytes())
        entry = {"file": name, "url": url, "sha256": digest,
                 "bytes": path.stat().st_size, "checked_utc": utc_now()}
        meta_path = data_dir / (name + ".download.json")
        if meta_path.exists():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if meta.get("sha256") == digest:
                entry["downloaded_utc"] = meta.get("downloaded_utc")
        records.append(entry)
    for archive, names in [
        ("gcmtestvectors.zip", [GCM_ENCRYPT, GCM_DECRYPT]),
        ("shabytetestvectors.zip", [SHA_SHORT, SHA_LONG]),
    ]:
        for name in names:
            data = archive_member(data_dir / archive, name)
            records.append({"file": name, "archive": archive,
                            "sha256": sha256(data), "bytes": len(data)})
    records.append({"file": "RFC 7748 sections 5.2, 6.1", "url": RFC_URL,
                    "representation": "public test vectors embedded in run_tests.py"})
    return records


def parse_rsp(data):
    """Read CAVP sections and records, including bare FAIL markers."""
    section = {}
    record = {}
    for raw_line in data.decode("utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            if record:
                yield {**section, **record}
                record = {}
            key, sep, value = line[1:-1].partition("=")
            if sep:
                section[key.strip()] = value.strip()
            continue
        if line == "FAIL":
            record["FAIL"] = True
            continue
        key, sep, value = line.partition("=")
        if not sep:
            continue
        key, value = key.strip(), value.strip()
        if key in ("Count", "Len") and record:
            yield {**section, **record}
            record = {}
        record[key] = value
    if record:
        yield {**section, **record}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--data-dir", type=Path, default=Path("data"))
    cli.add_argument("--refresh", action="store_true")
    args = cli.parse_args()
    obtain(args.data_dir, args.refresh)
    print(json.dumps(source_manifest(args.data_dir), indent=2))
