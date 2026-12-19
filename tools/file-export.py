import os
import json
import hashlib
import importlib

validator = importlib.import_module("tools.file-valid")


def save(data, name, size=None, out_dir="outputs/recovered", chain=None, chain_path=None):
    # Write recovered file
    os.makedirs(out_dir, exist_ok=True)
    payload = data[:size] if size is not None else data
    safe = os.path.basename(name).lstrip("_")
    path = os.path.join(out_dir, safe)

    # Update chain manifest without overwriting duplicate names
    if chain_path is None:
        parent = os.path.dirname(os.path.normpath(out_dir)) or "outputs"
        chain_path = os.path.join(parent, "chain.json")
    os.makedirs(os.path.dirname(chain_path) or ".", exist_ok=True)

    chains = {}
    if os.path.exists(chain_path) and os.path.getsize(chain_path) > 0:
        try:
            with open(chain_path, "r", encoding="utf-8") as f:
                chains = json.load(f)
        except Exception:
            chains = {}

    if os.path.exists(path) or safe in chains:
        stem, ext = os.path.splitext(safe)
        tag = chain[0] if chain else 1
        safe = f"{stem}__c{tag}{ext}"
        path = os.path.join(out_dir, safe)

    with open(path, "wb") as f:
        f.write(payload)

    sha = hashlib.sha256(payload).hexdigest()
    chains[safe] = {"chain": chain or [], "size": len(payload), "sha256": sha}
    with open(chain_path, "w", encoding="utf-8") as f:
        json.dump(chains, f, indent=2)

    return {"status": "ok", "path": path, "size": len(payload), "sha256": sha}


def execute(disk, info, args, fallback_name=None, fallback_size=None):
    # Export cluster chain
    chain = validator.parse(args)
    if not chain:
        return "Error: chain parameter is empty for file_export."

    name = args.get("name") or fallback_name or "recovered.bin"
    size = args.get("size") or fallback_size
    data_lba = info.get("data_lba", 0)
    spc = info.get("spc", 1)
    bps = info.get("bps", 512)

    parts = []
    for i, c in enumerate(chain):
        raw = disk.cluster(c, data_lba, spc, bps)
        if i < len(chain) - 1 and len(raw.rstrip(b"\x00")) < 64:
            return f"Validation failed for export: Cluster {c} is truncated or zeroed out."
        parts.append(raw)

    res = save(b"".join(parts), name, size=size, chain=chain)
    return f"File exported successfully: path={res['path']} size={res['size']} sha256={res['sha256']}"
