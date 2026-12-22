import os
import sys
import json
import hashlib


def digest(path):
    # Stream SHA-256
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as f:
        while True:
            buf = f.read(1048576)
            if not buf:
                break
            h.update(buf)
            total += len(buf)

    return h.hexdigest(), total


def _overlap(ranges, start, end):
    # Check interval overlap
    for s, e, owner in ranges:
        if start < e and end > s:
            return owner

    return None


def verify(img, proof_path):
    # Verify proof certificate
    with open(proof_path, "r", encoding="utf-8") as f:
        doc = json.load(f)

    proof_dir = os.path.realpath(os.path.dirname(os.path.abspath(proof_path)))
    img_sha, img_size = digest(img)
    if img_sha != doc.get("image_sha256") or img_size != doc.get("image_size"):
        return False, [{
            "name": os.path.basename(img),
            "proven": False,
            "reason": f"Disk image mismatch - expected {doc.get('image_sha256', '')[:16]} got {img_sha[:16]}",
        }]

    checks = []
    all_ok = True
    global_ranges = []

    with open(img, "rb") as disk:
        for entry in doc.get("files", []):
            name = entry.get("name", "unknown")
            status = entry.get("status", "complete")
            expected_sha = entry.get("output_sha256", "")
            expected_size = entry.get("size", 0)
            exts = entry.get("extents", [])

            out_path = entry.get("output_path", "")
            if not out_path:
                all_ok = False
                checks.append({"name": name, "proven": False, "reason": "Missing output path"})
                continue

            if not os.path.isabs(out_path):
                out_path = os.path.join(proof_dir, out_path)
            real_out = os.path.realpath(out_path)
            if os.path.commonpath([proof_dir, real_out]) != proof_dir:
                all_ok = False
                checks.append({"name": name, "proven": False, "reason": "Output path escapes proof directory"})
                continue

            if not os.path.exists(real_out):
                all_ok = False
                checks.append({"name": name, "proven": False, "reason": f"Missing output file: {out_path}"})
                continue

            file_sha, file_size = digest(real_out)
            if file_size != expected_size or file_sha != expected_sha:
                all_ok = False
                checks.append({"name": name, "proven": False, "reason": "Recovered file tampered or hash mismatch"})
                continue

            if not exts and expected_size > 0:
                all_ok = False
                checks.append({"name": name, "proven": False, "reason": "No disk extents declared"})
                continue

            # Reconstruct from disk
            h = hashlib.sha256()
            recon_len = 0
            disk_bytes = 0
            file_ranges = []
            err = None

            for ext in exts:
                etype = ext.get("type", "disk")
                length = ext.get("length", 0)
                if not isinstance(length, int) or length <= 0:
                    err = f"Invalid extent length: {length}"
                    break

                if etype == "gap":
                    if status != "partial":
                        err = "Gap extent not allowed in complete proof"
                        break
                    h.update(b"\x00" * length)
                    recon_len += length
                elif etype == "disk":
                    off = ext.get("offset", -1)
                    ext_sha = ext.get("sha256", "")
                    if not isinstance(off, int) or off < 0 or off + length > img_size:
                        err = f"Disk extent out of bounds {off}..{off + length}"
                        break
                    if not ext_sha:
                        err = f"Missing extent sha256 at offset {off}"
                        break
                    hit_self = _overlap(file_ranges, off, off + length)
                    if hit_self:
                        err = f"Duplicate intra-file extent at offset {off}"
                        break
                    hit_other = _overlap(global_ranges, off, off + length)
                    if hit_other:
                        err = f"Overlapping disk extent at offset {off} shared with {hit_other}"
                        break

                    disk.seek(off)
                    chunk = disk.read(length)
                    if len(chunk) != length:
                        err = f"Short disk read at offset {off}"
                        break
                    if hashlib.sha256(chunk).hexdigest() != ext_sha:
                        err = f"Extent hash mismatch at offset {off}"
                        break
                    h.update(chunk)
                    recon_len += length
                    disk_bytes += length
                    file_ranges.append((off, off + length, name))
                else:
                    err = f"Unknown extent type: {etype}"
                    break

            if not err and expected_size > 0 and disk_bytes == 0:
                err = "Zero disk-backed bytes in proof"

            if err:
                all_ok = False
                checks.append({"name": name, "proven": False, "reason": err})
                continue

            recon_sha = h.hexdigest()
            if recon_len != expected_size or recon_sha != expected_sha:
                all_ok = False
                checks.append({"name": name, "proven": False, "reason": "Reconstructed disk bytes do not match recovered file"})
                continue

            global_ranges.extend(file_ranges)
            rate = (disk_bytes / expected_size * 100.0) if expected_size > 0 else 100.0
            checks.append({
                "name": name,
                "status": status,
                "proven": True,
                "disk_bytes": disk_bytes,
                "size": expected_size,
                "rate": round(rate, 2),
                "sha256": recon_sha,
            })

    return all_ok, checks


def main():
    if len(sys.argv) < 3:
        print("Usage: python verify.py <disk_image> <proof.json>")
        sys.exit(2)

    img, proof_path = sys.argv[1], sys.argv[2]
    ok, checks = verify(img, proof_path)
    proven = sum(1 for c in checks if c["proven"])

    for c in checks:
        if c["proven"]:
            tag = "100% disk-backed" if c["status"] == "complete" else f"partial {c['rate']:.1f}% disk-backed, 0 fabricated"
            print(f"[PROVENANCE VERIFIED] {c['name']} - {c['size']} B - {tag} - sha256={c['sha256'][:16]}...")
        else:
            print(f"[TAMPERED]            {c['name']}: {c['reason']}")

    print(f"\nSummary: {proven} / {len(checks)} PROVENANCE VERIFIED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
