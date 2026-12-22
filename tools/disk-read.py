import os


class Disk:
    def __init__(self, path, base_lba=0):
        self.path = path
        self.base_lba = base_lba
        self.base_off = base_lba * 512
        self.fp = None
        self.total = 0
        self.open()

    def partition(self, base_lba=0):
        # Set partition offset
        self.base_lba = base_lba
        self.base_off = base_lba * 512

    def open(self):
        if not os.path.exists(self.path):
            raise FileNotFoundError(f"Image not found: {self.path}")
        self.fp = open(self.path, "rb")
        self.total = os.path.getsize(self.path)

    def read(self, offset, size=512):
        # Read raw bytes
        actual = self.base_off + offset
        if actual < 0 or actual >= self.total:
            return b""
        self.fp.seek(actual)
        return self.fp.read(min(size, self.total - actual))

    def sector(self, lba, size=512):
        return self.read(lba * size, size)

    def cluster(self, cid, data_lba, spc=8, bps=512):
        # Read cluster bytes
        if not isinstance(cid, int):
            try:
                cid = int(cid)
            except Exception:
                return b""

        if cid < 2:
            return b""
        off = (data_lba + (cid - 2) * spc) * bps
        return self.read(off, spc * bps)

    def size(self):
        return max(0, self.total - self.base_off)

    def close(self):
        if self.fp and not self.fp.closed:
            self.fp.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()


def execute(disk, info, args, chain=None):
    # Validate cluster argument
    cid = args.get("cluster")
    if cid is None:
        return "Error: cluster parameter is required for disk_read."

    size = args.get("size")
    data_lba = info.get("data_lba", 0)
    spc = info.get("spc", 1)
    bps = info.get("bps", 512)
    raw = disk.cluster(cid, data_lba, spc, bps)
    if not raw or not any(raw):
        return f"Cluster {cid} is empty or unallocated."
    if size:
        raw = raw[:size]

    # Format printable preview
    chars = [chr(b) if (32 <= b <= 126 or b in (10, 9)) and b != 27 else "." for b in raw]
    head = "".join(chars[:200])
    tail = "".join(chars[-200:])

    # Build seam preview
    seam = ""
    if chain:
        prev = chain[-1]
        prev_raw = disk.cluster(prev, data_lba, spc, bps)
        prev_tail = "".join(chr(b) if (32 <= b <= 126 or b in (10, 9)) and b != 27 else "." for b in prev_raw[-120:]).strip()
        cur_head = "".join(chr(b) if (32 <= b <= 126 or b in (10, 9)) and b != 27 else "." for b in raw[:120]).strip()
        seam = f"\n[Preview]:\nTail of cluster {prev}: ...{prev_tail}\nHead of cluster {cid}: {cur_head}...\nCombined: ...{prev_tail} {cur_head}..."

    return f"Cluster {cid} content {len(raw)} bytes:\n[Head]:\n{head}\n[Tail]:\n{tail}{seam}"
