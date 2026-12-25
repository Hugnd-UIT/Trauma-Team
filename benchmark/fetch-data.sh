#!/usr/bin/env bash

set -e
cd "$(dirname "$0")/.."

DEST="benchmark/dataset"
TMP="$DEST/_tmp"
UA="TraumaTeam-Benchmark/1.0"

mkdir -p "$DEST" "$TMP"

SOURCES=(
    "6-fat-undel.dd|zip|https://downloads.sourceforge.net/dftt/6-undel-fat.zip"
    "7-ntfs-undel.dd|zip|https://downloads.sourceforge.net/dftt/7-ntfs-undel.zip"
    "11-carve-fat.dd|zip|https://downloads.sourceforge.net/dftt/11-carve-fat.zip"
    "dfr-02-fat.dd|bz2|https://cfreds-archive.nist.gov/dfr-images/dfr-02-fat.dd.bz2"
    "dfr-07-fat.dd|bz2|https://cfreds-archive.nist.gov/dfr-images/dfr-07-fat.dd.bz2"
    "dfrws-2006-challenge.raw|zip|https://www.dropbox.com/s/genp058scvl8hbp/dfrws-2006-challenge.zip?dl=1"
    "dfrws-2007-challenge.img|zip|https://www.dropbox.com/s/5ze0r2o1vjxf811/dfrws-2007-challenge.zip?dl=1"
    "nps-2009-canon2.dd|e01|https://digitalcorpora.s3.amazonaws.com/corpora/drives/nps-2009-canon2/nps-2009-canon2-gen6.E01"
    "cfreds-rm2-fat32.dd|e01|https://cfreds-archive.nist.gov/data_leakage_case/images/rm%232/cfreds_2015_data_leakage_rm%232.E01"
)

une01() {
    local src="$1"
    local dst="$2"
    if command -v ewfexport >/dev/null 2>&1; then
        ewfexport -t "${dst%.dd}" -f raw -u "$src" >/dev/null
        mv "${dst%.dd}.raw" "$dst"
        return
    fi

    python - "$src" "$dst" <<'PY'
import sys, zlib, struct
src, dst = sys.argv[1], sys.argv[2]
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
                    chunk_sz, total_bytes = spc * bps, chunks * spc * bps
        elif stype == "table":
            thdr = f.read(24)
            cnt, base = struct.unpack_from("<IQ", thdr, 0)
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
PY
}

wipe() {
    local src="$1"
    local dst="$2"
    local mode="$3"
    [ -f "$src" ] || return 0
    [ -s "$dst" ] && return 0

    cp "$src" "$dst"
    if [ "$mode" = "mbr" ] || [ "$mode" = "vbr" ]; then
        dd if=/dev/zero of="$dst" bs=512 count=1 conv=notrunc status=none
    elif [ "$mode" = "ntfs" ]; then
        dd if=/dev/zero of="$dst" bs=512 count=1 conv=notrunc status=none
        local end_sec=$(( ($(wc -c < "$dst") / 512) - 1 ))
        dd if=/dev/zero of="$dst" bs=512 seek="$end_sec" count=1 conv=notrunc status=none
    fi
    echo "[+] Created $(basename "$dst") - wiped $mode"
}

for entry in "${SOURCES[@]}"; do
    IFS="|" read -r name kind url <<< "$entry"
    dst="$DEST/$name"

    if [ -s "$dst" ]; then
        echo "[=] Exists $name"
        continue
    fi

    arc="$TMP/$name.$kind"
    echo "[*] Downloading $name..."
    curl -L --fail -A "$UA" -o "$arc" "$url"

    if [ "$kind" = "zip" ]; then
        rm -rf "$TMP/unzip"
        mkdir -p "$TMP/unzip"
        unzip -oq "$arc" -d "$TMP/unzip"
        biggest="$(find "$TMP/unzip" -type f -printf '%s %p\n' | sort -nr | head -n1 | cut -d' ' -f2-)"
        mv "$biggest" "$dst"
        rm -rf "$TMP/unzip"
    elif [ "$kind" = "bz2" ]; then
        bunzip2 -c "$arc" > "$dst"
    elif [ "$kind" = "e01" ]; then
        une01 "$arc" "$dst"
    fi

    rm -f "$arc"
    echo "[+] Ready $name"
done

rmdir "$TMP" 2>/dev/null || true

wipe "$DEST/6-fat-undel.dd" "$DEST/6-fat-undel-novbr.dd" "vbr"
wipe "$DEST/7-ntfs-undel.dd" "$DEST/7-ntfs-undel-novbr.dd" "ntfs"
wipe "$DEST/dfr-02-fat.dd" "$DEST/dfr-02-fat-nombr.dd" "mbr"