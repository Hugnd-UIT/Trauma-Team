import os
import sys
import json
import hashlib


def sha256_file(path):
    # Stream-hash file without external dependencies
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


def verify(img, proof_path):
    # Independently verify recovered files directly against raw disk bytes
    with open(proof_path, "r", encoding="utf-8") as f:
        doc = json.load(f)

    proof_dir = os.path.dirname(os.path.abspath(proof_path))
    img_sha, img_size = sha256_file(img)
    if img_sha != doc.get("image_sha256") or img_size != doc.get("image_size"):
        return False, [{
            "name": os.path.basename(img),
            "proven": False,
            "reason": f"Disk image mismatch (expected {doc.get('image_sha256', '')[:16]}..., got {img_sha[:16]}...)",
        }]

    checks = []
    all_ok = True
    with open(img, "rb") as disk:
        for entry in doc.get("files", []):
            name = entry.get("name", "unknown")
            status = entry.get("status", "complete")
            expected_sha = entry.get("output_sha256", "")
            expected_size = entry.get("size", 0)
            exts = entry.get("extents", [])

            out_path = entry.get("output_path", "")
            if not os.path.isabs(out_path):
                cand = os.path.join(proof_dir, out_path)
                out_path = cand if os.path.exists(cand) else out_path

            if not os.path.exists(out_path):
                all_ok = False
                checks.append({"name": name, "proven": False, "reason": f"Missing output file: {out_path}"})
                continue

            file_sha, file_size = sha256_file(out_path)
            if file_size != expected_size or file_sha != expected_sha:
                all_ok = False
                checks.append({"name": name, "proven": False, "reason": "Recovered file tampered or hash mismatch"})
                continue

            if not exts and expected_size > 0:
                all_ok = False
                checks.append({"name": name, "proven": False, "reason": "No disk extents declared"})
                continue

            h = hashlib.sha256()
            recon_len = 0
            disk_bytes = 0
            err = None

            for ext in exts:
                etype = ext.get("type", "disk")
                length = ext.get("length", 0)
                if etype == "gap":
                    if status != "partial":
                        err = "Gap extent not allowed in complete proof"
                        break
                    h.update(b"\x00" * length)
                    recon_len += length
                elif etype == "disk":
                    off = ext.get("offset", -1)
                    if off < 0 or off + length > img_size:
                        err = f"Disk extent out of bounds ({off}..{off + length})"
                        break
                    disk.seek(off)
                    chunk = disk.read(length)
                    if len(chunk) != length:
                        err = f"Short disk read at offset {off}"
                        break
                    if ext.get("sha256") and hashlib.sha256(chunk).hexdigest() != ext["sha256"]:
                        err = f"Extent hash mismatch at offset {off}"
                        break
                    h.update(chunk)
                    recon_len += length
                    disk_bytes += length
                else:
                    err = f"Unknown extent type: {etype}"
                    break

            if err:
                all_ok = False
                checks.append({"name": name, "proven": False, "reason": err})
                continue

            recon_sha = h.hexdigest()
            if recon_len != expected_size or recon_sha != expected_sha:
                all_ok = False
                checks.append({"name": name, "proven": False, "reason": "Reconstructed disk bytes do not match recovered file"})
                continue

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
            print(f"[PROVEN]   {c['name']} ({c['size']} B, {tag}, sha256={c['sha256'][:16]}...)")
        else:
            print(f"[TAMPERED] {c['name']}: {c['reason']}")
    print(f"\nSummary: {proven} / {len(checks)} PROVEN")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
