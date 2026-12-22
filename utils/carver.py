import struct
import importlib

validator = importlib.import_module("tools.file-valid")


def png(raw, start=0):
    # Locate PNG IEND
    pos = start + 8
    bound = min(len(raw), start + 50 * 1024 * 1024)
    while pos + 8 <= bound:
        length = struct.unpack(">I", raw[pos:pos + 4])[0]
        ctype = raw[pos + 4:pos + 8]
        pos += 8 + length + 4
        if ctype == b"IEND":
            return pos - start

    return None


def jpg(raw, start=0):
    # Walk JPEG segments
    bound = min(len(raw), start + 50 * 1024 * 1024)
    if bound - start < 4 or raw[start:start + 2] != b"\xFF\xD8":
        return None
    pos = start + 2
    seen_sos = False

    while pos + 1 < bound:
        if raw[pos] != 0xFF:
            return None
        while pos < bound and raw[pos] == 0xFF:
            pos += 1
        if pos >= bound:
            return None
        marker = raw[pos]
        pos += 1

        if marker == 0xD9:
            return (pos - start) if seen_sos else None
        if marker in (0x00, 0x01) or 0xD0 <= marker <= 0xD7:
            continue
        if pos + 2 > bound:
            return None
        seg = struct.unpack_from(">H", raw, pos)[0]
        if seg < 2 or pos + seg > bound:
            return None
        pos += seg

        # Scan entropy stream
        if marker == 0xDA:
            seen_sos = True
            while pos + 1 < bound:
                nxt = raw.find(b"\xFF", pos, bound)
                if nxt == -1 or nxt + 1 >= bound:
                    return None
                code = raw[nxt + 1]
                if code == 0x00 or 0xD0 <= code <= 0xD7:
                    pos = nxt + 2
                elif code == 0xFF:
                    pos = nxt + 1
                else:
                    pos = nxt
                    break

    return None


def zip_size(raw, start=0):
    # Locate ZIP EOCD
    bound = min(len(raw), start + 100 * 1024 * 1024)
    eocd = raw.find(b"PK\x05\x06", start, bound)
    if eocd == -1 or eocd + 22 > len(raw):
        return None, None
    clen = struct.unpack_from("<H", raw, eocd + 20)[0]
    total = (eocd + 22 + clen) - start
    sniff = raw[start:eocd + 22]

    # Classify OOXML subtype
    ext = "zip"
    if b"word/document.xml" in sniff or (b"word/" in sniff and b"ppt/presentation.xml" not in sniff and b"xl/workbook.xml" not in sniff):
        ext = "docx"
    elif b"ppt/presentation.xml" in sniff or b"ppt/" in sniff:
        ext = "pptx"
    elif b"xl/workbook.xml" in sniff or b"xl/" in sniff:
        ext = "xlsx"

    return total, ext


def ole(raw, start=0):
    # Parse OLE2 header
    if len(raw) < start + 512:
        return None, None
    shift = struct.unpack_from("<H", raw, start + 0x1E)[0]
    if shift not in (9, 12):
        return None, None
    sec_sz = 1 << shift
    fats = struct.unpack_from("<I", raw, start + 0x2C)[0]
    difat_sec = struct.unpack_from("<I", raw, start + 0x44)[0]
    difat_cnt = struct.unpack_from("<I", raw, start + 0x48)[0]
    difat = list(struct.unpack_from("<109I", raw, start + 0x4C))

    # Follow DIFAT chain
    if fats > 109 and difat_cnt > 0:
        cur = difat_sec
        for _ in range(difat_cnt):
            if cur >= 0xFFFFFFFC:
                break
            doff = start + (cur + 1) * sec_sz
            if doff + sec_sz > len(raw):
                return None, None
            ents = struct.unpack_from(f"<{sec_sz // 4}I", raw, doff)
            difat.extend(ents[:-1])
            cur = ents[-1]

    # Compute allocated sectors
    max_sec = -1
    per_sec = sec_sz // 4
    for i in range(min(fats, len(difat))):
        fsec = difat[i]
        if fsec >= 0xFFFFFFFC:
            continue
        off = start + (fsec + 1) * sec_sz
        if off + sec_sz > len(raw):
            return None, None
        ents = struct.unpack_from(f"<{per_sec}I", raw, off)
        for idx, val in enumerate(ents):
            if val != 0xFFFFFFFF:
                num = i * per_sec + idx
                if num > max_sec:
                    max_sec = num

    if max_sec >= 0:
        size = (max_sec + 2) * sec_sz
    elif fats == 0:
        size = sec_sz * 2
    else:
        return None, None

    if start + size > len(raw):
        return None, None

    # Classify OLE2 subtype
    sniff = raw[start:start + size]
    ext = "doc"
    if b"W\x00o\x00r\x00k\x00b\x00o\x00o\x00k" in sniff or b"B\x00o\x00o\x00k\x00\x00" in sniff:
        ext = "xls"
    elif b"P\x00o\x00w\x00e\x00r\x00P\x00o\x00i\x00n\x00t" in sniff:
        ext = "ppt"
    elif b"W\x00o\x00r\x00d\x00D\x00o\x00c\x00u\x00m\x00e\x00n\x00t" in sniff:
        ext = "doc"

    return size, ext


def pdf(raw, start=0):
    # Locate PDF EOF
    bound = min(len(raw), start + 100 * 1024 * 1024)
    idx = raw.find(b"%%EOF", start, bound)
    if idx == -1:
        return None

    end = idx + 5
    while end < bound and raw[end:end + 1] in (b"\r", b"\n"):
        end += 1

    # Extend incremental PDFs
    while end < bound:
        peek = end
        while peek < bound and raw[peek:peek + 1] in (b" ", b"\t", b"\r", b"\n"):
            peek += 1
        tail = raw[peek:peek + 32]
        if not tail or tail.startswith(b"%PDF-"):
            break
        cont = (
            tail.startswith((b"xref", b"trailer", b"startxref", b"%"))
            or (tail[0:1].isdigit() and b" obj" in tail)
        )
        if not cont:
            break
        nxt = raw.find(b"%%EOF", peek, bound)
        if nxt == -1:
            return None
        end = nxt + 5
        while end < bound and raw[end:end + 1] in (b"\r", b"\n"):
            end += 1

    return end - start


def classify(text):
    # Detect source language
    head = text[:2048]
    s = head.lstrip()
    if s.startswith("{") or s.startswith("["):
        ok, _ = validator.validate(text.encode("utf-8", errors="ignore"), "json")
        if ok:
            return "json"

    if "package main" in head or ("func " in head and "struct {" in head):
        return "go"
    if "impl " in head and "fn " in head:
        return "rs"
    if "public class " in head and ("package " in head or "System." in head):
        return "java"
    if "using System;" in head or ("namespace " in head and "public class " in head):
        return "cs"
    if "def " in head and ("import " in head or "from " in head):
        return "py"
    if ("interface " in head or "export function " in head) and any(t in head for t in (": number", ": string", ": boolean")):
        return "ts"
    if ("const " in head or "function " in head or "require(" in head) and "=>" in text[:4096] or "require(" in head:
        return "js"
    if "#include <iostream>" in head or "namespace " in head or "std::" in head or "class " in head:
        return "cpp"
    if "#ifndef " in head and "#define " in head:
        return "h"
    if "#include " in head and ("int " in head or "void " in head or "struct " in head):
        return "c"
    return "txt"


def measure(buf, kind):
    # Dispatch size calculator
    if kind == "png":
        return png(buf, 0), "png"
    if kind == "jpg":
        return jpg(buf, 0), "jpg"
    if kind == "zip":
        return zip_size(buf, 0)
    if kind == "ole":
        return ole(buf, 0)
    if kind == "pdf":
        return pdf(buf, 0), "pdf"
    return None, kind


def carve(disk, chunk=1048576, limit=None):
    # Pass 1 binary signatures
    total = disk.size()
    files = []
    seen = set()
    ranges = []
    pos = 0
    idx = 1

    sigs = [
        (b"\x89PNG\r\n\x1a\n", "png"),
        (b"\xFF\xD8\xFF", "jpg"),
        (b"PK\x03\x04", "zip"),
        (b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", "ole"),
        (b"%PDF-", "pdf")
    ]

    while pos < total and (limit is None or len(files) < limit):
        covered = [e for s, e in ranges if s <= pos < e]
        if covered:
            pos = max(covered)
            continue

        buf = disk.read(pos, chunk + 16384)
        if not buf or len(buf) < 512:
            break

        cursor = 0
        while cursor < min(len(buf), chunk) and (limit is None or len(files) < limit):
            hit = -1
            kind = None
            for sig, stype in sigs:
                h = buf.find(sig, cursor)
                if h != -1 and (hit == -1 or h < hit):
                    hit = h
                    kind = stype

            if hit == -1 or hit >= chunk:
                break

            off = pos + hit
            if off in seen or any(s <= off < e for s, e in ranges):
                cursor = hit + 4
                continue

            size, ext = measure(buf[hit:], kind)
            if not size and off < total:
                big = disk.read(off, min(16 * 1024 * 1024, total - off))
                size, ext = measure(big, kind)

            if size and size > 0 and off + size <= total:
                payload = disk.read(off, size)
                ok, _ = validator.validate(payload, ext)
                if ok:
                    seen.add(off)
                    ranges.append((off, off + size))
                    name = f"carved_{idx}.{ext}"
                    files.append({
                        "name": name,
                        "path": f"/{name}",
                        "cluster": off // 4096,
                        "size": len(payload),
                        "deleted": True,
                        "is_dir": False,
                        "lang": ext,
                        "offset": off,
                        "carved": True,
                        "payload": payload
                    })
                    idx += 1
                    cursor = hit + size
                    continue

            cursor = hit + 4

        pos += chunk

    # Pass 2 contiguous text
    csize = 4096
    off = 0
    while off < total and (limit is None or len(files) < limit):
        if any(s <= off < e for s, e in ranges):
            off += csize
            continue
        head = disk.read(off, min(csize, total - off))
        if not head or not any(head):
            off += csize
            continue
        body = head.rstrip(b"\x00")
        if len(body) >= 64 and not any(b > 126 or (b < 32 and b not in (9, 10, 13)) for b in body):
            start = off
            parts = []
            cur = off
            while cur < total and not any(s <= cur < e for s, e in ranges):
                blk = disk.read(cur, min(csize, total - cur))
                if not blk or not any(blk):
                    break
                sblk = blk.rstrip(b"\x00")
                if any(b > 126 or (b < 32 and b not in (9, 10, 13)) for b in sblk):
                    break
                parts.append(blk)
                cur += csize
                if len(sblk) < len(blk):
                    break

            if parts:
                payload = b"".join(parts).rstrip(b"\x00")
                if len(payload) >= 128:
                    ext = classify(payload.decode("utf-8", errors="ignore"))
                    ok, _ = validator.validate(payload, ext)
                    if ok:
                        ranges.append((start, cur))
                        name = f"carved_{idx}.{ext}"
                        files.append({
                            "name": name,
                            "path": f"/{name}",
                            "cluster": start // csize,
                            "size": len(payload),
                            "deleted": True,
                            "is_dir": False,
                            "lang": ext,
                            "offset": start,
                            "carved": True,
                            "payload": payload
                        })
                        idx += 1
                        off = cur
                        continue

        off += csize

    return files
