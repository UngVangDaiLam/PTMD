"""Tải sdist (.tar.gz/.zip) của gói SẠCH từ PyPI mà KHÔNG chạy code của gói.

    python -m scripts.fetch_sdist six requests==2.32.3            # vào data/benign/
    python -m scripts.fetch_sdist --from-file benign_list.txt --out data/benign
    python -m scripts.fetch_sdist six --dry-run                   # chỉ in URL + SHA-256, không tải

Vì sao không dùng `pip download --no-deps --no-binary :all: <tên>`: với sdist, pip phải dựng
môi trường build và gọi build backend của gói (setup.py / pyproject) để lấy metadata, tức là CHẠY
code của gói, trái CLAUDE.md mục 2. Script này chỉ:
1. gọi PyPI JSON API (`https://pypi.org/pypi/<tên>[/<phiên bản>]/json`) để lấy URL file sdist và SHA-256;
2. tải đúng file đó (giới hạn kích thước), kiểm SHA-256 khớp với PyPI rồi mới lưu;
3. ghi `fetched.csv` (tên, phiên bản, file, sha256, url, ngày đăng, cột `ly_do` để trống cho người chọn điền).
Không giải nén, không cài, không import gì của gói.

CHỈ dùng cho gói sạch. Mẫu độc lấy từ bộ DataDog (zip có mật khẩu), không tải từ PyPI.
Danh sách trong `--from-file`: mỗi dòng `tên` hoặc `tên==phiên bản`, dòng trống và `#...` bỏ qua.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

PYPI_JSON = "https://pypi.org/pypi/{name}/json"
PYPI_JSON_VER = "https://pypi.org/pypi/{name}/{version}/json"
ALLOWED_HOSTS = ("https://files.pythonhosted.org/",)
MAX_BYTES = 50 * 1024 * 1024
TIMEOUT_S = 60
USER_AGENT = "PTMD-fetch-sdist/1.0"
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+!_-]{0,63}$")
CSV_FIELDS = ["name", "version", "filename", "sha256", "size", "url", "upload_time", "ly_do"]


class FetchError(Exception):
    pass


@dataclass
class Fetched:
    name: str
    version: str
    filename: str
    sha256: str
    size: int
    url: str
    upload_time: str
    path: Path | None


def parse_spec(spec: str) -> tuple[str, str | None]:
    name, _, version = spec.strip().partition("==")
    name, version = name.strip(), version.strip() or None
    if not _NAME.match(name):
        raise FetchError(f"tên gói không hợp lệ: {spec!r}")
    if version is not None and not _VERSION.match(version):
        raise FetchError(f"phiên bản không hợp lệ: {spec!r}")
    return name, version


def read_list(path: Path) -> list[str]:
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def _session():
    import requests
    s = requests.Session()
    s.headers["User-Agent"] = USER_AGENT
    return s


def pick_sdist(meta: dict) -> dict:
    """Chọn file sdist trong mục `urls` của PyPI JSON (ưu tiên .tar.gz)."""
    sd = [u for u in meta.get("urls", []) if u.get("packagetype") == "sdist" and not u.get("yanked")]
    if not sd:
        raise FetchError("phiên bản này không có sdist (chỉ có wheel) hoặc đã bị gỡ")
    sd.sort(key=lambda u: (not str(u.get("filename", "")).endswith(".tar.gz"), u.get("filename", "")))
    return sd[0]


def fetch(spec: str, out_dir: Path, get: Callable | None = None, dry_run: bool = False,
          max_bytes: int = MAX_BYTES) -> Fetched:
    name, version = parse_spec(spec)
    get = get or _session().get
    url = PYPI_JSON_VER.format(name=name, version=version) if version else PYPI_JSON.format(name=name)
    r = get(url, timeout=TIMEOUT_S)
    if r.status_code == 404:
        raise FetchError(f"không có trên PyPI: {spec}")
    r.raise_for_status()
    meta = r.json()
    info = pick_sdist(meta)
    filename = Path(str(info["filename"])).name      # chặn tên file chứa đường dẫn
    dl_url, want = str(info["url"]), str(info.get("digests", {}).get("sha256", "")).lower()
    if not dl_url.startswith(ALLOWED_HOSTS):
        raise FetchError(f"URL tải không thuộc PyPI: {dl_url}")
    if not re.fullmatch(r"[0-9a-f]{64}", want):
        raise FetchError("PyPI không trả SHA-256 cho file này")
    size = int(info.get("size") or 0)
    if size > max_bytes:
        raise FetchError(f"file quá lớn ({size} B > {max_bytes} B)")
    res = Fetched(name, str(meta.get("info", {}).get("version") or version or ""), filename, want, size,
                  dl_url, str(info.get("upload_time_iso_8601") or info.get("upload_time") or ""), None)
    if dry_run:
        return res

    out_dir.mkdir(parents=True, exist_ok=True)
    dest = out_dir / filename
    if dest.is_file() and _sha256(dest) == want:
        res.path = dest
        return res
    h, n = hashlib.sha256(), 0
    with tempfile.NamedTemporaryFile(dir=out_dir, prefix=".part-", delete=False) as tmp:
        tmp_path = Path(tmp.name)
        try:
            with get(dl_url, timeout=TIMEOUT_S, stream=True) as resp:
                resp.raise_for_status()
                for chunk in resp.iter_content(1 << 16):
                    n += len(chunk)
                    if n > max_bytes:
                        raise FetchError(f"file vượt {max_bytes} B khi tải")
                    h.update(chunk)
                    tmp.write(chunk)
        except BaseException:
            tmp.close()
            tmp_path.unlink(missing_ok=True)
            raise
    if h.hexdigest() != want:
        tmp_path.unlink(missing_ok=True)
        raise FetchError(f"SHA-256 không khớp PyPI ({h.hexdigest()[:12]}… != {want[:12]}…), đã xoá file")
    tmp_path.replace(dest)
    res.path, res.size = dest, n
    return res


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def append_csv(rows: list[Fetched], csv_path: Path) -> None:
    """Thêm vào fetched.csv; dòng trùng (tên, phiên bản, file) thì giữ dòng cũ để không mất cột ly_do."""
    existing: list[dict] = []
    if csv_path.is_file():
        with open(csv_path, encoding="utf-8", newline="") as f:
            existing = list(csv.DictReader(f))
    seen = {(r["name"], r["version"], r["filename"]) for r in existing}
    for r in rows:
        if (r.name, r.version, r.filename) not in seen:
            existing.append({"name": r.name, "version": r.version, "filename": r.filename, "sha256": r.sha256,
                             "size": r.size, "url": r.url, "upload_time": r.upload_time, "ly_do": ""})
    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        w.writeheader()
        for row in existing:
            w.writerow({k: row.get(k, "") for k in CSV_FIELDS})


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m scripts.fetch_sdist")
    ap.add_argument("packages", nargs="*", help="tên hoặc tên==phiên bản")
    ap.add_argument("--from-file", type=Path, help="file danh sách, mỗi dòng một gói")
    ap.add_argument("--out", type=Path, default=Path("data/benign"))
    ap.add_argument("--dry-run", action="store_true", help="chỉ tra PyPI, không tải")
    a = ap.parse_args(argv)
    specs = list(a.packages) + (read_list(a.from_file) if a.from_file else [])
    if not specs:
        ap.error("cần ít nhất một gói hoặc --from-file")

    ok: list[Fetched] = []
    failed = 0
    for spec in specs:
        try:
            res = fetch(spec, a.out, dry_run=a.dry_run)
        except Exception as e:   # một gói lỗi không dừng cả danh sách
            failed += 1
            print(f"LỖI  {spec}: {e}", file=sys.stderr)
            continue
        ok.append(res)
        where = "(dry-run)" if a.dry_run else str(res.path)
        print(f"OK   {res.name}=={res.version}  {res.filename}  sha256={res.sha256[:16]}…  {where}")
    if ok and not a.dry_run:
        append_csv(ok, a.out / "fetched.csv")
        print(f"đã ghi {a.out / 'fetched.csv'} (điền cột ly_do cho từng gói)")
    print(f"{len(ok)} gói OK, {failed} lỗi")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
