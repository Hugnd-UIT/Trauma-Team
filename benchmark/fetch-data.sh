#!/usr/bin/env bash

set -e
cd "$(dirname "$0")/.."

python - "$@" <<'PY'
import os
import sys
import bz2
import zlib
import struct
import shutil
import zipfile
import urllib.request

DEST = os.path.join("benchmark", "dataset")
TMP = os.path.join(DEST, "_tmp")
UA = {"User-Agent": "Trauma-Team/1.0"}

SOURCES = [
    ("6-fat-undel.dd", "zip", "https://downloads.sourceforge.net/dftt/6-undel-fat.zip"),
    ("7-ntfs-undel.dd", "zip", "https://downloads.sourceforge.net/dftt/7-undel-ntfs.zip"),
    ("11-carve-fat.dd", "zip", "https://downloads.sourceforge.net/dftt/11-carve-fat.zip"),
    ("dfr-02-fat.dd", "bz2", "https://cfreds-archive.nist.gov/dfr-images/dfr-02-fat.dd.bz2"),
    ("dfr-07-fat.dd", "bz2", "https://cfreds-archive.nist.gov/dfr-images/dfr-07-fat.dd.bz2"),
    ("dfrws-2006-challenge.raw", "zip", "https://www.dropbox.com/s/genp058scvl8hbp/dfrws-2006-challenge.zip?dl=1"),
    ("dfrws-2007-challenge.img", "zip", "https://www.dropbox.com/s/5ze0r2o1vjxf811/dfrws-2007-challenge.zip?dl=1"),
    ("nps-2009-canon2.dd", "e01", "https://digitalcorpora.s3.amazonaws.com/corpora/drives/nps-2009-canon2/nps-2009-canon2-gen6.E01"),
    ("cfreds-rm2-fat32.dd", "e01", "https://cfreds-archive.nist.gov/data_leakage_case/images/rm%232/cfreds_2015_data_leakage_rm%232.E01"),
]


def download(url, path):
    # Stream download file
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=300) as res, open(path, "wb") as out:
        total = int(res.headers.get("Content-Length") or 0)
        done = 0
        while True:
            buf = res.read(1048576)
            if not buf:
                break
            out.write(buf)
            done += len(buf)
            if total:
                pct = done * 100 // total
                print(f"\r  downloading {done / 1048576:.1f}/{total / 1048576:.1f} MB - {pct}%", end="", flush=True)
    if total:
        print(flush=True)


def unzip(src, dst):
    # Extract image
    with zipfile.ZipFile(src, "r") as zf:
        cands = [i for i in zf.infolist() if not i.is_dir() and i.filename.lower().endswith((".dd", ".img", ".raw"))]
        if not cands:
            cands = [i for i in zf.infolist() if not i.is_dir()]
        pick = max(cands, key=lambda i: i.file_size)
        with zf.open(pick) as fin, open(dst, "wb") as fout:
            shutil.copyfileobj(fin, fout, 1048576)


def une01(src, dst):
    # Convert E01 to raw
    with open(src, "rb") as f, open(dst, "wb") as out:
        if f.read(8) != b"EVF\x09\x0d\x0a\xff\x00":
            raise ValueError("Invalid E01 header")
        f.seek(13)
        chunk_sz, total_bytes, written = 32768, 0, 0
        
        while True:
            pos = f.tell()
            hdr = f.read(76)
            
            if len(hdr) < 76:
                break
            stype = hdr[:16].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
            nxt, sec_sz = struct.unpack_from("<QQ", hdr, 16)
            
            if stype in ("volume", "disk"):
                body = f.read(min(1052, max(0, sec_sz - 76)))
                if len(body) >= 20:
                    chunks, spc, bps = struct.unpack_from("<III", body, 4)
                    if spc > 0 and bps > 0:
                        chunk_sz = spc * bps
                        total_bytes = chunks * chunk_sz
            elif stype == "table":
                thdr = f.read(24)
                cnt = struct.unpack_from("<I", thdr, 0)[0]
                base = struct.unpack_from("<Q", thdr, 8)[0]
                offs = struct.unpack(f"<{cnt}I", f.read(cnt * 4))
                
                for i, raw_off in enumerate(offs):
                    comp = bool(raw_off & 0x80000000)
                    off = base + (raw_off & 0x7FFFFFFF)
                    rlen = max(0, base + (offs[i + 1] & 0x7FFFFFFF) - off) if i + 1 < cnt else chunk_sz + 128
                    f.seek(off)
                    blob = f.read(rlen)
                    data = zlib.decompress(blob) if comp else blob[:chunk_sz]
                    
                    if total_bytes and written + len(data) > total_bytes:
                        data = data[:total_bytes - written]
                    out.write(data)
                    written += len(data)
            if stype == "done" or nxt <= pos:
                break
            f.seek(nxt)


def wipe(src, dst, mode):
    # Create wiped-metadata copy
    if os.path.exists(dst) or not os.path.exists(src):
        return
    shutil.copy2(src, dst)
    sz = os.path.getsize(dst)
    with open(dst, "r+b") as f:
        f.seek(0)
        f.write(b"\x00" * 512)
        if mode == "ntfs" and sz >= 8192:
            f.seek(sz - 512)
            f.write(b"\x00" * 512)
    print(f"[+] Built {os.path.basename(dst)}", flush=True)


os.makedirs(DEST, exist_ok=True)
os.makedirs(TMP, exist_ok=True)
filt = set(sys.argv[1:]) if len(sys.argv) > 1 else None

for name, kind, url in SOURCES:
    if filt and name not in filt:
        continue
    dst = os.path.join(DEST, name)
    if os.path.exists(dst) and os.path.getsize(dst) > 0:
        print(f"[=] Exists {name} - {os.path.getsize(dst) / 1048576:.1f} MB", flush=True)
        continue
    arc = os.path.join(TMP, f"{name}.{kind}")
    print(f"[+] Fetching {name}...", flush=True)
    try:
        download(url, arc)
        if kind == "zip":
            unzip(arc, dst)
        elif kind == "bz2":
            with bz2.open(arc, "rb") as fin, open(dst, "wb") as fout:
                shutil.copyfileobj(fin, fout, 1048576)
        elif kind == "e01":
            une01(arc, dst)
        print(f"[+] Ready {name} - {os.path.getsize(dst) / 1048576:.1f} MB", flush=True)
    except Exception as e:
        print(f"[!] Failed {name}: {e}", flush=True)
        if os.path.exists(dst):
            os.remove(dst)
    finally:
        if os.path.exists(arc):
            os.remove(arc)

if os.path.exists(TMP) and not os.listdir(TMP):
    shutil.rmtree(TMP, ignore_errors=True)

wipe(os.path.join(DEST, "6-fat-undel.dd"), os.path.join(DEST, "6-fat-undel-novbr.dd"), "vbr")
wipe(os.path.join(DEST, "7-ntfs-undel.dd"), os.path.join(DEST, "7-ntfs-undel-novbr.dd"), "ntfs")
wipe(os.path.join(DEST, "dfr-02-fat.dd"), os.path.join(DEST, "dfr-02-fat-nombr.dd"), "mbr")
PY