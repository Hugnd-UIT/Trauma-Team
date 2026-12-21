import ast
import re
import json
import io
import struct
import zipfile
import zlib

LANGS = {
    "c": ("c", r"\b(int|void|char|return|if|for|while|include|struct|typedef)\b", "C"),
    "cpp": ("cpp", r"\b(int|void|char|return|if|for|while|include|struct|class|namespace|std)\b", "C++"),
    "h": ("c", r"\b(int|void|char|return|if|for|while|include|struct|define|ifndef|typedef)\b", "C/C++ header"),
    "cs": ("csharp", r"\b(using|namespace|class|public|private|static|void|string|int)\b", "C#"),
    "rs": ("rust", r"\b(fn|let|mut|struct|enum|impl|pub|match|use|mod|trait|unsafe|where|type)\b", "Rust"),
    "rust": ("rust", r"\b(fn|let|mut|struct|enum|impl|pub|match|use|mod|trait|unsafe|where|type)\b", "Rust"),
    "go": ("go", r"\b(package|import|func|type|struct|interface|var|const|chan|defer|go|select|return)\b", "Go"),
    "golang": ("go", r"\b(package|import|func|type|struct|interface|var|const|chan|defer|go|select|return)\b", "Go"),
    "js": ("javascript", r"\b(function|const|let|var|return|import|export|class|async|await)\b", "JavaScript"),
    "jsx": ("javascript", r"\b(function|const|let|var|return|import|export|class|async|await)\b", "JavaScript"),
    "ts": ("typescript", r"\b(function|const|let|var|return|import|export|class|async|await|interface|type)\b", "TypeScript"),
    "tsx": ("tsx", r"\b(function|const|let|var|return|import|export|class|async|await|interface|type)\b", "TypeScript"),
    "java": ("java", r"\b(package|import|public|class|interface|private|protected|static|final|void|return|new)\b", "Java"),
}

_PARSERS = {}
CODE_LANGS = set(LANGS.keys()) | {"py", "json"}
ZIP_LANGS = {"zip", "docx", "xlsx", "pptx"}
BINARY_LANGS = ZIP_LANGS | {"png", "jpg", "jpeg", "pdf", "ole", "doc", "xls", "ppt"}
BINARY_SIGS = (b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06", b"\x89PNG", b"\xFF\xD8", b"%PDF")
FOREIGN_SIGS = (b"PK\x03\x04", b"\x89PNG\r\n\x1a\n", b"\xFF\xD8\xFF", b"%PDF-", b"\xD0\xCF\x11\xE0")


def cluster_ok(raw, lang, is_last=False):
    # Per-cluster structural sanity check shared across validators and solvers
    if not raw:
        return False, "empty"
    body = raw.rstrip(b"\x00")
    if not is_last and len(body) < 64:
        return False, "truncated or zeroed out"
    kind = (lang or "").lower().lstrip(".")
    if kind in BINARY_LANGS:
        if not is_last and len(body) < len(raw) - 512:
            return False, "has trailing null padding and is not a full cluster"
        if len(body) >= 64:
            has_bin = any(b > 126 or (b < 32 and b not in (9, 10, 13)) for b in body)
            if not has_bin and not any(sig in raw for sig in BINARY_SIGS):
                return False, "is plain ASCII text, not binary"
        return True, None
    if kind in CODE_LANGS:
        if not is_last and b"\x00" in raw:
            return False, "contains unexpected null bytes"
        if any(sig in body for sig in FOREIGN_SIGS):
            return False, "contains foreign binary signature"
    elif kind in ("txt", ""):
        if not is_last and (b"\x00" * 4 in raw or raw.count(b"\x00") > max(8, len(raw) // 64)):
            return False, "contains unexpected null bytes"
        if any(sig in body for sig in FOREIGN_SIGS):
            return False, "contains foreign binary signature"
        if any(0 < b < 32 and b not in (9, 10, 13) for b in body):
            return False, "contains binary control bytes"
    return True, None


def brackets(text):
    # Verify bracket balance
    stack = []
    pairs = {")": "(", "}": "{", "]": "["}
    in_str = False
    quote = ""

    for i, ch in enumerate(text):
        if ch in ('"', "'") and (i == 0 or text[i - 1] != "\\"):
            if not in_str:
                in_str = True
                quote = ch
            elif quote == ch:
                in_str = False
            continue
        if in_str:
            continue
        if ch in pairs.values():
            stack.append(ch)
        elif ch in pairs:
            if not stack or stack[-1] != pairs[ch]:
                return False, f"Unmatched '{ch}'"
            stack.pop()

    if stack:
        return False, f"Unclosed '{stack[-1]}'"
    return True, None


def code(text, lang, complete=True):
    # Validate source syntax with AST
    if lang == "py":
        if not complete:
            ok, err = brackets(text)
            return (False, f"Rogue closing bracket: {err}") if (not ok and err and "Unmatched" in err) else (True, None)
        try:
            ast.parse(text)
            return True, None
        except SyntaxError as e:
            return False, f"SyntaxError: {e.msg} at line {e.lineno}"

    if lang == "json":
        if not complete:
            ok, err = brackets(text)
            return (False, f"Rogue closing bracket: {err}") if (not ok and err and "Unmatched" in err) else (True, None)
        try:
            json.loads(text)
            return True, None
        except Exception as e:
            return False, f"JSON syntax error: {e}"

    if lang in LANGS:
        ts_name, pat, label = LANGS[lang]
        if lang == "c":
            stripped = re.sub(r"//.*|/\*.*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'", " ", text, flags=re.DOTALL)
            if re.search(r"\b(class\s+\w+|namespace\s+\w+|<iostream>|<vector>|std::)\b", stripped):
                return False, "C++ syntax detected in C source"

        # Fast rogue-bracket check
        if not complete:
            ok, err = brackets(text)
            if not ok and err and "Unmatched" in err:
                return False, f"Rogue closing bracket: {err}"

        # Parse with tree-sitter AST
        raw = text.encode("utf-8", errors="ignore")
        parser = _PARSERS.get(ts_name)
        if parser is None:
            try:
                from tree_sitter_language_pack import get_parser
                parser = get_parser(ts_name)
                _PARSERS[ts_name] = parser
            except Exception:
                parser = False
                _PARSERS[ts_name] = False

        if parser:
            if complete or len(raw) <= 65536:
                tree = parser.parse(raw)
                if tree.root_node.has_error:
                    tail = len(raw.rstrip())
                    stack = [tree.root_node]
                    while stack:
                        node = stack.pop()
                        if node.is_error or node.is_missing:
                            if complete:
                                return False, f"{label} AST syntax error at line {node.start_point[0] + 1}"
                            if node.end_byte < tail and raw[node.end_byte:tail].count(b"\n") >= 2:
                                return False, f"{label} AST syntax error at line {node.start_point[0] + 1}"
                        elif node.has_error:
                            stack.extend(reversed(node.children))
        elif complete:
            ok, err = brackets(text)
            if not ok:
                return False, err

        if complete and not re.search(pat, text):
            return False, f"Missing {label} language keywords"

    return True, None


def zip_ok(content, complete=True):
    # Validate ZIP archive
    raw = content if isinstance(content, (bytes, bytearray)) else content.encode("utf-8", errors="ignore")
    if complete:
        if len(raw) < 22 or not raw.startswith(b"PK\x03\x04"):
            return False, "Invalid ZIP header"
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                bad = zf.testzip()
                if bad is not None:
                    return False, f"Corrupted file inside archive: {bad}"
                return True, None
        except Exception as e:
            return False, f"ZIP validation error: {e}"

    # Validate partial stream
    if len(raw) < 4:
        return True, None
    if not raw.startswith(b"PK\x03\x04"):
        return False, "Invalid ZIP header: missing PK header"

    idx = 0
    while idx + 30 <= len(raw):
        sig = raw[idx:idx + 4]
        if sig in (b"PK\x01\x02", b"PK\x05\x06"):
            break
        if sig != b"PK\x03\x04":
            return False, f"Corrupted ZIP stream at offset {idx}"
        flags, method = struct.unpack_from("<HH", raw, idx + 6)
        hdr_crc, hdr_csize, _ = struct.unpack_from("<III", raw, idx + 14)
        nlen, elen = struct.unpack_from("<HH", raw, idx + 26)
        fname = raw[idx + 30:idx + 30 + nlen].decode("utf-8", errors="ignore")
        start = idx + 30 + nlen + elen
        if start > len(raw):
            break
        has_desc = (flags & 0x08) != 0

        if method == 0:
            if start + hdr_csize <= len(raw):
                calc = zlib.crc32(raw[start:start + hdr_csize]) & 0xFFFFFFFF
                if hdr_crc != 0 and calc != hdr_crc:
                    return False, f"Corrupted file inside archive: {fname} CRC mismatch"
                idx = start + hdr_csize
            else:
                break
        elif method == 8:
            dec = zlib.decompressobj(-15)
            chunk = raw[start:]
            try:
                out = dec.decompress(chunk)
            except Exception as e:
                return False, f"Corrupted deflate stream inside archive: {fname}: {e}"
            if dec.eof:
                cur = start + len(chunk) - len(dec.unused_data)
                calc = zlib.crc32(out) & 0xFFFFFFFF
                exp = hdr_crc
                if has_desc and cur + 4 <= len(raw) and raw[cur:cur + 4] == b"PK\x07\x08":
                    if cur + 16 <= len(raw):
                        exp = struct.unpack_from("<I", raw, cur + 4)[0]
                        cur += 16
                elif has_desc and cur + 12 <= len(raw) and raw[cur:cur + 4] not in (b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06"):
                    exp = struct.unpack_from("<I", raw, cur)[0]
                    cur += 12
                if exp != 0 and calc != exp:
                    return False, f"Corrupted file inside archive: {fname} CRC mismatch"
                idx = cur
            else:
                break
        else:
            break

    if b"PK\x05\x06" in raw:
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                bad = zf.testzip()
                if bad is not None:
                    return False, f"Corrupted file inside archive: {bad}"
        except Exception as e:
            return False, f"ZIP archive error: {e}"
    return True, None


def ole(content):
    # Verify OLE2 structure
    raw = content if isinstance(content, (bytes, bytearray)) else content.encode("utf-8", errors="ignore")
    if len(raw) < 512 or not raw.startswith(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"):
        return False, "Invalid OLE2 compound file header"
    shift = struct.unpack_from("<H", raw, 0x1E)[0]
    if shift not in (9, 12):
        return False, "Invalid OLE2 sector shift"

    sec_sz = 1 << shift
    fats = struct.unpack_from("<I", raw, 0x2C)[0]
    if fats > 0:
        difat_sec = struct.unpack_from("<I", raw, 0x44)[0]
        difat_cnt = struct.unpack_from("<I", raw, 0x48)[0]
        difat = list(struct.unpack_from("<109I", raw, 0x4C))
        if fats > 109 and difat_cnt > 0:
            cur = difat_sec
            for _ in range(difat_cnt):
                if cur >= 0xFFFFFFFC:
                    break
                doff = (cur + 1) * sec_sz
                if doff + sec_sz > len(raw):
                    return False, f"Truncated OLE2 file: missing DIFAT sector {cur}"
                ents = struct.unpack_from(f"<{sec_sz // 4}I", raw, doff)
                difat.extend(ents[:-1])
                cur = ents[-1]

        max_sec = -1
        per_sec = sec_sz // 4
        for i in range(min(fats, len(difat))):
            fsec = difat[i]
            if fsec >= 0xFFFFFFFC:
                continue
            off = (fsec + 1) * sec_sz
            if off + sec_sz > len(raw):
                return False, f"Truncated OLE2 file: missing FAT sector {fsec}"
            ents = struct.unpack_from(f"<{per_sec}I", raw, off)
            for idx, val in enumerate(ents):
                if val != 0xFFFFFFFF:
                    num = i * per_sec + idx
                    if num > max_sec:
                        max_sec = num
        if max_sec >= 0:
            expected = (max_sec + 2) * sec_sz
            if len(raw) < expected:
                return False, f"Truncated OLE2 file: expected at least {expected} bytes, got {len(raw)}"

    return True, None


def png(content, complete=True):
    # Verify PNG chunks
    raw = content if isinstance(content, (bytes, bytearray)) else content.encode("utf-8", errors="ignore")
    if len(raw) < 16 or not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return False, "Invalid PNG signature"
    if complete and b"IEND" not in raw:
        return False, "Missing PNG IEND chunk"

    pos = 8
    idat = []
    while pos + 8 <= len(raw):
        length, ctype = struct.unpack(">I4s", raw[pos:pos + 8])
        if not all(65 <= b <= 90 or 97 <= b <= 122 for b in ctype):
            return False, f"Invalid PNG chunk type {ctype!r}"
        pos += 8
        if pos + length + 4 > len(raw):
            if complete:
                return False, f"Truncated PNG chunk data for {ctype}"
            return True, None
        cdata = raw[pos:pos + length]
        crc = struct.unpack(">I", raw[pos + length:pos + length + 4])[0]
        pos += length + 4
        if crc != (zlib.crc32(ctype + cdata) & 0xFFFFFFFF):
            return False, f"PNG CRC mismatch in {ctype.decode('ascii', errors='ignore')} chunk"
        if ctype == b"IDAT":
            idat.append(cdata)
        elif ctype == b"IEND":
            break

    if complete and idat:
        try:
            zlib.decompress(b"".join(idat))
        except Exception as e:
            return False, f"Corrupted PNG image stream: {e}"
    return True, None


def jpg(content, complete=True):
    # Verify JPEG header
    raw = content if isinstance(content, (bytes, bytearray)) else content.encode("utf-8", errors="ignore")
    if len(raw) < 4 or not raw.startswith(b"\xFF\xD8\xFF"):
        return False, "Invalid JPEG SOI header"
    if complete and b"\xFF\xD9" not in raw:
        return False, "Missing JPEG EOI marker"
    if len(raw) <= 512:
        return True, None

    # Parse JPEG markers
    pos = 2
    n = len(raw)
    huff = {}
    qt = {}
    w = h = 0
    comps = []
    dri = 0
    sos = None
    scan = []
    progressive = False

    while pos + 2 <= n:
        if raw[pos] != 0xFF:
            pos += 1
            continue
        while pos < n and raw[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = raw[pos]
        pos += 1
        if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
            if marker == 0xD9:
                break
            continue
        if pos + 2 > n:
            return (False, "Truncated JPEG marker") if complete else (True, None)
        mlen = struct.unpack_from(">H", raw, pos)[0]
        if mlen < 2 or pos + mlen > n:
            return (False, "Truncated JPEG segment") if complete else (True, None)
        md = raw[pos + 2:pos + mlen]
        pos += mlen

        if marker == 0xDB:
            p = 0
            while p < len(md):
                pq, tq = md[p] >> 4, md[p] & 0x0F
                p += 1
                if pq == 0 and p + 64 <= len(md):
                    qt[tq] = md[p]
                    p += 64
                elif pq == 1 and p + 128 <= len(md):
                    qt[tq] = struct.unpack_from(">H", md, p)[0]
                    p += 128
                else:
                    break
        elif marker == 0xC0:
            if len(md) < 6:
                return False, "Invalid JPEG SOF0 header"
            if md[0] != 8:
                progressive = True
                continue
            h, w, nf = struct.unpack_from(">HHB", md, 1)
            if w == 0 or h == 0 or len(md) < 6 + nf * 3:
                return False, "Invalid JPEG dimensions"
            comps = []
            for i in range(nf):
                cid, samp, qid = struct.unpack_from(">BBB", md, 6 + i * 3)
                hs, vs = samp >> 4, samp & 0x0F
                if hs == 0 or vs == 0:
                    return False, "Invalid JPEG sampling factor"
                comps.append((cid, hs, vs, qid))
        elif marker == 0xC2:
            progressive = True
            break
        elif marker == 0xDD:
            if len(md) >= 2:
                dri = struct.unpack_from(">H", md, 0)[0]
        elif marker == 0xC4:
            p = 0
            while p + 17 <= len(md):
                tc, th = md[p] >> 4, md[p] & 0x0F
                counts = md[p + 1:p + 17]
                p += 17
                if p + sum(counts) > len(md):
                    return False, "Truncated JPEG Huffman table"
                tbl = {}
                bits = 0
                for bl in range(1, 17):
                    for _ in range(counts[bl - 1]):
                        tbl[(bl, bits)] = md[p]
                        p += 1
                        bits += 1
                    bits <<= 1
                huff[(tc, th)] = tbl
        elif marker == 0xDA:
            if len(md) < 1 or len(md) < 1 + md[0] * 2:
                return False, "Invalid JPEG SOS header"
            scan = [(md[1 + i * 2], md[2 + i * 2] >> 4, md[2 + i * 2] & 0x0F) for i in range(md[0])]
            sos = pos
            break

    # Decode baseline MCUs
    if not progressive and sos is not None and comps:
        max_h = max(c[1] for c in comps)
        max_v = max(c[2] for c in comps)
        total = ((w + max_h * 8 - 1) // (max_h * 8)) * ((h + max_v * 8 - 1) // (max_v * 8))
        cmap = {c[0]: (c[1], c[2], c[3]) for c in comps}
        dc = {c[0]: 0 for c in comps}

        p = sos
        bb = 0
        bc = 0

        def next_byte():
            nonlocal p
            if p >= n:
                return None
            b = raw[p]
            if b == 0xFF:
                if p + 1 >= n:
                    return None
                if raw[p + 1] == 0x00:
                    p += 2
                    return 0xFF
                return -1
            p += 1
            return b

        def read_bit():
            nonlocal bb, bc
            if bc == 0:
                nb = next_byte()
                if nb is None or nb < 0:
                    return nb
                bb = nb
                bc = 8
            bc -= 1
            return (bb >> bc) & 1

        def read_bits(k):
            nonlocal bb, bc
            while bc < k:
                nb = next_byte()
                if nb is None or nb < 0:
                    return nb
                bb = (bb << 8) | nb
                bc += 8
            bc -= k
            return (bb >> bc) & ((1 << k) - 1)

        def decode(tbl):
            val = 0
            for bl in range(1, 17):
                b = read_bit()
                if b is None:
                    return None
                if b < 0:
                    return -2
                val = (val << 1) | b
                sym = tbl.get((bl, val))
                if sym is not None:
                    return sym
            return -1

        for mcu in range(total):
            for cs, td, ta in scan:
                if cs not in cmap:
                    return False, "Unknown JPEG scan component"
                hs, vs, tq = cmap[cs]
                dc_tbl = huff.get((0, td))
                ac_tbl = huff.get((1, ta))
                if not dc_tbl or not ac_tbl:
                    return False, "Missing JPEG Huffman table"
                q0 = qt.get(tq, 1)
                dc_limit = 1024 + max(256, q0 * 2)

                for _ in range(hs * vs):
                    s = decode(dc_tbl)
                    if s is None:
                        return (False, f"Premature JPEG EOF in DC at MCU {mcu}/{total}") if complete else (True, None)
                    if s == -2:
                        return False, f"Unexpected JPEG marker in DC scan at MCU {mcu}/{total}"
                    if s < 0 or s > 11:
                        return False, f"Corrupted JPEG Huffman stream (invalid DC code at MCU {mcu})"
                    if s > 0:
                        v = read_bits(s)
                        if v is None:
                            return (False, f"Premature JPEG EOF in DC bits at MCU {mcu}/{total}") if complete else (True, None)
                        if v < 0:
                            return False, f"Unexpected JPEG marker in DC bits at MCU {mcu}/{total}"
                        if v < (1 << (s - 1)):
                            v -= (1 << s) - 1
                        dc[cs] += v
                    if abs(dc[cs] * q0) > dc_limit:
                        return False, f"Corrupted JPEG DC coefficient out of bounds at MCU {mcu} (scaled DC={dc[cs] * q0})"

                    k = 1
                    while k < 64:
                        rs = decode(ac_tbl)
                        if rs is None:
                            return (False, f"Premature JPEG EOF in AC at MCU {mcu}/{total}") if complete else (True, None)
                        if rs == -2:
                            return False, f"Unexpected JPEG marker in AC scan at MCU {mcu}/{total}"
                        if rs < 0:
                            return False, f"Corrupted JPEG Huffman stream (invalid AC code at MCU {mcu})"
                        if rs == 0x00:
                            break
                        if rs == 0xF0:
                            k += 16
                            continue
                        k += (rs >> 4)
                        if k >= 64:
                            return False, f"Corrupted JPEG AC block overflow at MCU {mcu}"
                        sz = rs & 0x0F
                        if sz > 0:
                            v = read_bits(sz)
                            if v is None:
                                return (False, f"Premature JPEG EOF in AC bits at MCU {mcu}/{total}") if complete else (True, None)
                            if v < 0:
                                return False, f"Unexpected JPEG marker in AC bits at MCU {mcu}/{total}"
                        k += 1

            # Handle restart interval
            if dri > 0 and (mcu + 1) % dri == 0 and mcu + 1 < total:
                bb = bc = 0
                while p < n and raw[p] == 0xFF and p + 1 < n and raw[p + 1] == 0xFF:
                    p += 1
                if p + 1 >= n:
                    return (False, f"Premature JPEG EOF at restart marker after MCU {mcu}") if complete else (True, None)
                if raw[p] == 0xFF and 0xD0 <= raw[p + 1] <= 0xD7:
                    p += 2
                    dc = {c[0]: 0 for c in comps}
                else:
                    return False, f"Missing JPEG restart marker after MCU {mcu}"

        if complete:
            eoi = raw.find(b"\xFF\xD9", p)
            if eoi == -1:
                return False, "Missing JPEG EOI marker after scan data"
            if eoi - p > 4:
                return False, f"Corrupted JPEG stream: {eoi - p} unconsumed entropy bytes before EOI"

    # Decode full image
    if complete:
        try:
            from PIL import Image
            img = Image.open(io.BytesIO(raw))
            img.load()
        except Exception as e:
            return False, f"Corrupted JPEG image: {e}"

    return True, None


def pdf(content):
    # Verify PDF structure
    raw = content if isinstance(content, (bytes, bytearray)) else content.encode("utf-8", errors="ignore")
    if len(raw) < 8 or not raw.startswith(b"%PDF-"):
        return False, "Invalid PDF header"
    if b"%%EOF" not in raw:
        return False, "Missing PDF EOF marker"
    if len(raw) > 512:
        if b"obj" not in raw or b"endobj" not in raw:
            return False, "Missing PDF object definitions"
        xrefs = list(re.finditer(rb"startxref\s+(\d+)\s+%%EOF", raw))
        if not xrefs:
            return False, "Missing PDF startxref before EOF"
        off = int(xrefs[-1].group(1))
        if off <= 0 or off >= len(raw):
            return False, f"Invalid PDF startxref offset {off}"
        if not raw.rstrip(b"\r\n\t \x00").endswith(b"%%EOF"):
            return False, "PDF payload does not terminate at %%EOF"
    return True, None


def txt(content, complete=True):
    # Validate plain UTF-8 text without binary artifacts
    raw = content if isinstance(content, (bytes, bytearray)) else str(content).encode("utf-8", errors="ignore")
    body = raw.rstrip(b"\x00") if complete else raw
    if not body:
        return (False, "Empty text file") if complete else (True, None)
    if b"\x00" * 4 in body or body.count(b"\x00") > max(8, len(body) // 64):
        return False, "Unexpected null byte in text stream"
    for sig in FOREIGN_SIGS:
        if body.startswith(sig) or sig in body:
            return False, f"Foreign binary signature detected in text: {sig!r}"
    if any(0 < b < 32 and b not in (9, 10, 13) for b in body):
        return False, "Binary control byte detected in text"
    try:
        body.decode("utf-8")
    except UnicodeDecodeError as e:
        # Allow a single split UTF-8 codepoint at the end of a partial stream
        if not complete and e.end == len(body) and len(body) - e.start <= 3:
            return True, None
        return False, f"Invalid UTF-8 byte sequence at offset {e.start}"
    return True, None


def validate(content, lang):
    # Dispatch format validator
    raw = content if isinstance(content, (bytes, bytearray)) else str(content).encode("utf-8", errors="ignore")
    kind = lang.lower().lstrip(".")

    if kind in ("zip", "docx", "xlsx", "pptx"):
        ok, err = zip_ok(raw, complete=True)
        if not ok:
            return False, err
        prefix = {"docx": "word/", "xlsx": "xl/", "pptx": "ppt/"}.get(kind)
        if prefix:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                if not any(n.startswith(prefix) for n in zf.namelist()):
                    return False, f"Archive is not a valid {kind.upper()} (missing {prefix})"
        return True, None
    if kind in ("ole", "doc", "xls", "ppt"):
        return zip_ok(raw, complete=True) if raw.startswith(b"PK\x03\x04") else ole(raw)
    if kind == "png":
        return png(raw)
    if kind in ("jpg", "jpeg"):
        return jpg(raw, complete=True)
    if kind == "pdf":
        return pdf(raw)
    if kind == "txt":
        return txt(raw, complete=True)
    if kind in ("raw", ""):
        return (True, None) if raw else (False, "Empty payload")

    text = raw.decode("utf-8", errors="ignore").rstrip("\x00")
    return code(text, kind, complete=True)


def verify(content, lang):
    # Validate and score confidence
    ok, err = validate(content, lang)
    kind = (lang or "").lower().lstrip(".")
    if not ok:
        return False, err, {"confidence": 0.0, "oracle": "failed", "checks": [err]}

    if kind == "py":
        meta = {"confidence": 1.0, "oracle": "python-ast", "checks": ["ast.parse"]}
    elif kind == "json":
        meta = {"confidence": 1.0, "oracle": "json-parser", "checks": ["json.loads"]}
    elif kind in LANGS:
        ts_name = LANGS[kind][0]
        exact = bool(_PARSERS.get(ts_name))
        meta = {
            "confidence": 1.0 if exact else 0.8,
            "oracle": f"tree-sitter-{ts_name}" if exact else "bracket-heuristic",
            "checks": ["ast-syntax", "language-keywords"]
        }
    elif kind in ZIP_LANGS:
        checks = ["zip-eocd", "deflate-stream", "crc32"]
        if kind != "zip":
            checks.append(f"ooxml-{kind}-layout")
        meta = {"confidence": 1.0, "oracle": "zip-crc32", "checks": checks}
    elif kind == "png":
        meta = {"confidence": 1.0, "oracle": "png-crc32", "checks": ["chunk-crc32", "idat-zlib", "iend"]}
    elif kind in ("jpg", "jpeg"):
        meta = {"confidence": 1.0, "oracle": "jpeg-iso10918", "checks": ["huffman-mcu", "dct-dc-bound", "pillow-decode"]}
    elif kind in ("ole", "doc", "xls", "ppt"):
        meta = {"confidence": 0.9, "oracle": "ole2-fat", "checks": ["ole2-header", "difat-chain", "sector-bounds"]}
    elif kind == "pdf":
        meta = {"confidence": 0.9, "oracle": "pdf-xref", "checks": ["pdf-header", "obj-endobj", "startxref", "eof"]}
    elif kind == "txt":
        meta = {"confidence": 0.7, "oracle": "utf8-text", "checks": ["utf8-decode", "no-binary-controls"]}
    else:
        meta = {"confidence": 0.6, "oracle": "raw-binary", "checks": ["non-empty"]}

    return True, None, meta


def partial(payload, lang):
    # Validate an incomplete cluster stream prefix using format rules
    kind = (lang or "").lower().lstrip(".")
    if kind in ("zip", "docx", "xlsx", "pptx"):
        return zip_ok(payload, complete=False)
    if kind in ("jpg", "jpeg") and len(payload) > 512:
        return jpg(payload, complete=False)
    if kind == "png":
        return png(payload, complete=False)
    if kind in ("txt", ""):
        return txt(payload, complete=False)
    if kind in CODE_LANGS:
        if b"\x00" in payload:
            return False, "Unexpected null byte in source stream"
        text = payload.decode("utf-8", errors="ignore")
        return code(text, kind, complete=False)
    return True, None


def parse(args, fallback=None):
    # Extract chain argument
    raw = args.get("chain")
    if not raw and "ranges" in args:
        raw = args.get("ranges")
    elif not raw and "range" in args:
        raw = args.get("range")
    if raw is None:
        return []

    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, (list, int)):
                raw = parsed
        except Exception:
            pass

    # Handle string notation
    if isinstance(raw, str):
        clean = raw.strip("[]() ")
        if ".." in clean:
            parts = [p.strip() for p in clean.split("..", 1)]
            try:
                s, e = int(parts[0]), int(parts[1])
                return list(range(s, e + 1)) if s <= e else list(range(s, e - 1, -1))
            except Exception:
                pass
        try:
            val = int(clean)
            if fallback and val not in fallback:
                return list(fallback) + [val]
            return [val]
        except Exception:
            return []

    if isinstance(raw, int):
        if fallback and raw not in fallback:
            return list(fallback) + [raw]
        return [raw]

    # Expand nested ranges
    flat = []
    if isinstance(raw, list):
        if len(raw) == 2 and all(isinstance(x, (int, str)) for x in raw):
            if "range" in args and not args.get("chain") and not args.get("ranges"):
                try:
                    s, e = int(raw[0]), int(raw[1])
                    return list(range(s, e + 1)) if s <= e else list(range(s, e - 1, -1))
                except Exception:
                    pass

        for item in raw:
            if isinstance(item, int):
                flat.append(item)
            elif isinstance(item, str):
                try:
                    flat.append(int(item))
                except Exception:
                    pass
            elif isinstance(item, (list, tuple)):
                if len(item) == 2 and all(isinstance(x, (int, str)) for x in item):
                    try:
                        s, e = int(item[0]), int(item[1])
                        flat.extend(range(s, e + 1) if s <= e else range(s, e - 1, -1))
                    except Exception:
                        pass
                else:
                    for sub in item:
                        try:
                            flat.append(int(sub))
                        except Exception:
                            pass

        if fallback and flat and fallback[0] not in flat:
            return list(fallback) + [c for c in flat if c not in fallback]

    return flat


def execute(disk, info, args, default_lang="c", target_size=None, needed=None, fallback=None, locked=None):
    # Enforce schema keys
    if "chain" not in args and "ranges" not in args and "range" not in args:
        bad = [k for k in args if k != "lang"]
        hint = f" Found unknown keys: {bad}." if bad else ""
        return f"Error: file_valid requires 'chain' parameter with cluster list or ranges.{hint} Example: file_valid: {{\"chain\": [[105, 201], [203, 204]]}}"

    chain = parse(args, fallback=fallback)
    if not chain:
        return "Error: chain parameter is empty."

    lang = args.get("lang") or default_lang
    kind = lang.lower().lstrip(".")
    data_lba = info.get("data_lba", 0)
    spc = info.get("spc", 1)
    bps = info.get("bps", 512)
    label = f"[{chain[0]}..{chain[-1]}] {len(chain)} clusters" if len(chain) > 40 else str(chain)

    if locked:
        for c in chain[1:]:
            if c in locked:
                owner = locked[c] if isinstance(locked, dict) else "another file"
                return f"Chain {label} is INVALID for {lang}. Cluster {c} is locked by {owner}."

    # Assemble cluster payload using shared cluster_ok helper
    parts = []
    for i, c in enumerate(chain):
        raw = disk.cluster(c, data_lba, spc, bps)
        is_last = needed is not None and len(chain) == needed and i == len(chain) - 1
        ok_c, reason = cluster_ok(raw, kind, is_last=is_last)
        if not ok_c:
            return f"Chain {label} is INVALID for {lang}. Cluster {c} {reason}."
        parts.append(raw)

    payload = b"".join(parts)
    if target_size:
        payload = payload[:target_size]

    # Validate complete file
    if needed and len(chain) == needed:
        ok, err = validate(payload, lang)
        if ok:
            return f"Chain {label} is VALID for {lang}. Complete file 100%."
        return f"Chain {label} is INVALID for {lang}. Error: {err}"

    # Validate partial stream via shared helper
    ok, err = partial(payload, kind)
    if not ok:
        return f"Chain {label} is INVALID for {lang}. {err}"

    return f"Chain {label} is VALID for {lang}. Structural continuity verified."
