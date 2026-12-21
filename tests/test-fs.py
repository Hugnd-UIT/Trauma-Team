import os
import sys
import struct
import unittest
import importlib

project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from src import detect
from src import build
router = importlib.import_module("file-systems.router")
fat32_info = importlib.import_module("file-systems.fat.fat32-info")
fat_info = importlib.import_module("file-systems.fat.fat-info")
ntfs_info = importlib.import_module("file-systems.ntfs.ntfs-info")
disk_read = importlib.import_module("tools.disk-read")


class DummyDisk:
    def __init__(self, data_dict, total_size=1048576):
        self.data_dict = data_dict
        self.total_size = total_size

    def size(self):
        return self.total_size

    def read(self, offset, size=512):
        if isinstance(self.data_dict, (bytes, bytearray)):
            return bytes(self.data_dict[offset:offset + size])
        if offset in self.data_dict:
            return self.data_dict[offset][:size]
        return b"\x00" * size

    def cluster(self, cluster_id, data_lba, sectors_per_cluster=2, bytes_per_sector=512):
        offset = (data_lba + (cluster_id - 2) * sectors_per_cluster) * bytes_per_sector
        return self.read(offset, sectors_per_cluster * bytes_per_sector)


class TestFileSystems(unittest.TestCase):

    def test_detect_all_filesystems(self):
        short_bytes = b"\x00" * 200
        result_short = detect.parse(short_bytes)
        self.assertEqual(result_short.get("fs"), "UNKNOWN")

        ntfs_sector = bytearray(512)
        ntfs_sector[3:11] = b"NTFS    "
        struct.pack_into("<H", ntfs_sector, 0x0B, 512)
        ntfs_sector[0x0D] = 8
        struct.pack_into("<q", ntfs_sector, 0x30, 4096)
        ntfs_sector[510:512] = b"\x55\xaa"
        result_ntfs = detect.parse(bytes(ntfs_sector))
        self.assertEqual(result_ntfs.get("fs"), "NTFS")
        self.assertEqual(result_ntfs.get("mft_cluster"), 4096)

        fat32_sector = bytearray(512)
        fat32_sector[0x52:0x5A] = b"FAT32   "
        struct.pack_into("<H", fat32_sector, 0x0B, 512)
        fat32_sector[0x0D] = 2
        struct.pack_into("<H", fat32_sector, 0x0E, 32)
        fat32_sector[0x10] = 2
        struct.pack_into("<I", fat32_sector, 0x24, 1024)
        fat32_sector[510:512] = b"\x55\xaa"
        result_fat32 = detect.parse(bytes(fat32_sector))
        self.assertEqual(result_fat32.get("fs"), "FAT32")

        fat16_sector = bytearray(512)
        fat16_sector[0x36:0x3E] = b"FAT16   "
        struct.pack_into("<H", fat16_sector, 0x0B, 512)
        fat16_sector[0x0D] = 4
        struct.pack_into("<H", fat16_sector, 0x0E, 1)
        struct.pack_into("<H", fat16_sector, 0x11, 512)
        fat16_sector[510:512] = b"\x55\xaa"
        result_fat16 = detect.parse(bytes(fat16_sector))
        self.assertEqual(result_fat16.get("fs"), "FAT16")

    def test_directory_tree_building(self):
        sample_items = [
            {"path": "/src/main.c", "is_dir": False, "size": 1024, "deleted": False},
            {"path": "/src/_trash.c", "is_dir": False, "size": 512, "deleted": True}
        ]
        tree = build.tree(sample_items)
        self.assertIn("src", tree["children"])
        self.assertIn("main.c", tree["children"]["src"]["children"])
        self.assertIn("_trash.c", tree["children"]["src"]["children"])
        rendered_lines = build.render(tree)
        self.assertTrue(len(rendered_lines) > 0)

    def test_fat32_scanner(self):
        lfn_entry = bytearray(32)
        lfn_entry[0] = 0x41
        lfn_entry[0x0B] = 0x0F
        lfn_entry[1:11] = "Docum".encode("utf-16le")
        lfn_entry[14:26] = "ent\x00\xff\xff".encode("utf-16le")
        lfn_entry[28:32] = "\xff\xff".encode("utf-16le")

        decoded = fat32_info.lfn(bytes(lfn_entry))
        self.assertEqual(decoded, "Document")

    def test_fat16_scanner(self):
        lfn_entry = bytearray(32)
        lfn_entry[0] = 0x41
        lfn_entry[0x0B] = 0x0F
        lfn_entry[1:11] = "Notes".encode("utf-16le")
        lfn_entry[14:26] = ".txt\x00\xff".encode("utf-16le")
        lfn_entry[28:32] = "\xff\xff".encode("utf-16le")

        decoded = fat_info.lfn(bytes(lfn_entry))
        self.assertEqual(decoded, "Notes.txt")

    def test_ntfs_scanner_data_runs(self):
        raw_runs = bytes([0x21, 0x04, 0x10, 0x00, 0x00])
        decoded_runs = ntfs_info.runs(raw_runs, 0, len(raw_runs))
        self.assertEqual(len(decoded_runs), 1)
        self.assertEqual(decoded_runs[0], (4, 16))

    def test_ntfs_orphaned_carving(self):
        disk_bytes = bytearray(4096)
        rec = bytearray(1024)
        rec[:4] = b"FILE"
        struct.pack_into("<H", rec, 0x14, 0x30)
        struct.pack_into("<H", rec, 0x16, 0x01)
        fn_name = "server.c"
        fn_len = len(fn_name)
        total_fn_len = 0x18 + 0x42 + fn_len * 2
        fn_data = bytearray(total_fn_len)
        struct.pack_into("<II", fn_data, 0, 0x30, total_fn_len)
        struct.pack_into("<H", fn_data, 0x14, 0x18)
        fn_data[0x18 + 0x40] = fn_len
        fn_data[0x18 + 0x41] = 0x01
        for i, c in enumerate(fn_name):
            fn_data[0x18 + 0x42 + i * 2:0x18 + 0x42 + i * 2 + 2] = c.encode("utf-16le")
        rec[0x30:0x30 + total_fn_len] = fn_data
        disk_bytes[1024:2048] = rec
        dummy = DummyDisk(bytes(disk_bytes))
        records = ntfs_info.scan(dummy, {"fs": "NTFS", "bps": 512, "mft_lba": 9999})
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["name"], "server.c")

    def test_router_dispatch(self):
        dummy_disk = DummyDisk({})
        self.assertEqual(router.scan(dummy_disk, {"fs": "UNKNOWN"}), [])

        image_path = "test.img"
        if os.path.exists(image_path):
            disk = disk_read.Disk(image_path)
            info = detect.detect(disk)
            self.assertEqual(info.get("fs"), "FAT32")
            records = router.scan(disk, info)
            disk.close()
            self.assertGreater(len(records), 0)


    def test_parse_mbr_and_gpt(self):
        parse_mod = importlib.import_module("src.parse")

        mbr_disk_bytes = bytearray(2048 * 512 + 512)
        mbr_disk_bytes[510:512] = b"\x55\xaa"
        struct.pack_into("<B", mbr_disk_bytes, 0x1BE, 0x80)
        struct.pack_into("<B", mbr_disk_bytes, 0x1BE + 4, 0x0C)
        struct.pack_into("<I", mbr_disk_bytes, 0x1BE + 8, 2048)
        struct.pack_into("<I", mbr_disk_bytes, 0x1BE + 12, 1000)

        vbr_p1 = bytearray(512)
        vbr_p1[0x52:0x5A] = b"FAT32   "
        struct.pack_into("<H", vbr_p1, 0x0B, 512)
        vbr_p1[0x0D] = 8
        struct.pack_into("<H", vbr_p1, 0x0E, 32)
        vbr_p1[0x10] = 2
        struct.pack_into("<I", vbr_p1, 0x24, 128)
        struct.pack_into("<I", vbr_p1, 0x2C, 2)
        vbr_p1[510:512] = b"\x55\xaa"
        mbr_disk_bytes[2048 * 512:2048 * 512 + 512] = vbr_p1

        dummy_mbr = DummyDisk(bytes(mbr_disk_bytes), total_size=len(mbr_disk_bytes))
        dummy_mbr.partition = lambda base_lba=0: None
        dummy_mbr.sector = lambda lba, size=512: bytes(mbr_disk_bytes[lba * size:(lba + 1) * size])

        mbr_parts = parse_mod.scan(dummy_mbr)
        self.assertEqual(len(mbr_parts), 1)
        self.assertEqual(mbr_parts[0]["scheme"], "MBR")
        self.assertEqual(mbr_parts[0]["start_lba"], 2048)
        self.assertEqual(mbr_parts[0]["fs"], "FAT32")

        gpt_disk_bytes = bytearray(34 * 512 + 512)
        gpt_disk_bytes[512:520] = b"EFI PART"
        struct.pack_into("<I", gpt_disk_bytes, 512 + 0x08, 0x00010000)
        struct.pack_into("<I", gpt_disk_bytes, 512 + 0x0C, 92)
        struct.pack_into("<Q", gpt_disk_bytes, 512 + 0x48, 2)
        struct.pack_into("<I", gpt_disk_bytes, 512 + 0x50, 128)
        struct.pack_into("<I", gpt_disk_bytes, 512 + 0x54, 128)

        gpt_entry = bytearray(128)
        gpt_entry[:16] = b"\x01" * 16
        struct.pack_into("<Q", gpt_entry, 0x20, 2048)
        struct.pack_into("<Q", gpt_entry, 0x28, 4095)
        gpt_disk_bytes[2 * 512:2 * 512 + 128] = gpt_entry

        dummy_gpt = DummyDisk(bytes(gpt_disk_bytes), total_size=len(gpt_disk_bytes))
        dummy_gpt.partition = lambda base_lba=0: None
        dummy_gpt.sector = lambda lba, size=512: bytes(gpt_disk_bytes[lba * size:(lba + 1) * size])

        gpt_parts = parse_mod.scan(dummy_gpt)
        self.assertEqual(len(gpt_parts), 1)
        self.assertEqual(gpt_parts[0]["scheme"], "GPT")
        self.assertEqual(gpt_parts[0]["start_lba"], 2048)

    def test_fs_anomaly_detection(self):
        anomaly = importlib.import_module("src.anomaly")

        ntfs_disk = DummyDisk(b"\x00" * 65536, total_size=65536)
        ntfs_info = {"fs": "NTFS", "csize": 4096}
        ntfs_items = [
            {"id": 30, "name": "a.txt", "path": "/a.txt", "parent_id": 5, "size": 4096, "is_dir": False, "resident": False, "runs": [(1, 2)]},
            {"id": 31, "name": "b.txt", "path": "/b.txt", "parent_id": 5, "size": 8192, "is_dir": False, "resident": False, "runs": [(1, 2)]},
            {"id": 32, "name": "orphan.txt", "path": "/orphan.txt", "parent_id": 30, "size": 100, "is_dir": False, "resident": True, "runs": []},
            {"id": 33, "name": "loopA", "path": "/loopA", "parent_id": 34, "size": 0, "is_dir": True, "resident": False, "runs": []},
            {"id": 34, "name": "loopB", "path": "/loopB", "parent_id": 33, "size": 0, "is_dir": True, "resident": False, "runs": []},
            {"id": 35, "name": "oob.bin", "path": "/oob.bin", "parent_id": 5, "size": 4096, "is_dir": False, "resident": False, "runs": [(2, 99)]},
        ]
        ntfs_issues = anomaly.detect(ntfs_disk, ntfs_info, ntfs_items)
        ntfs_types = {iss["type"] for iss in ntfs_issues}
        self.assertIn("cross_link", ntfs_types)
        self.assertIn("size_mismatch", ntfs_types)
        self.assertIn("orphan_parent", ntfs_types)
        self.assertIn("dir_loop", ntfs_types)
        self.assertIn("bad_cluster", ntfs_types)

        fat_raw = bytearray(65536)
        struct.pack_into("<H", fat_raw, 512 + 2 * 2, 3)
        struct.pack_into("<H", fat_raw, 512 + 3 * 2, 2)
        struct.pack_into("<H", fat_raw, 512 + 4 * 2, 0xFFF7)
        fat_disk = DummyDisk(bytes(fat_raw), total_size=len(fat_raw))
        fat_info = {"fs": "FAT16", "bps": 512, "spc": 2, "res": 1, "data_lba": 16, "csize": 1024}
        fat_items = [
            {"name": "LOOPDIR", "path": "/LOOPDIR", "cluster": 2, "size": 0, "deleted": False, "is_dir": True},
            {"name": "BAD.TXT", "path": "/BAD.TXT", "cluster": 4, "size": 4096, "deleted": False, "is_dir": False},
        ]
        fat_issues = anomaly.detect(fat_disk, fat_info, fat_items)
        fat_types = {iss["type"] for iss in fat_issues}
        self.assertIn("dir_loop", fat_types)
        self.assertIn("bad_cluster", fat_types)
        self.assertIn("size_mismatch", fat_types)

    def test_stage2_wiped_mbr_backup_gpt_vbr_and_sdet_geometry(self):
        parse_mod = importlib.import_module("src.parse")
        detect_mod = importlib.import_module("src.detect")
        router_mod = importlib.import_module("file-systems.router")

        buf = bytearray(256 * 512)
        vbr = bytearray(512)
        vbr[0:3] = b"\xEB\x58\x90"
        vbr[3:11] = b"MSDOS5.0"
        struct.pack_into("<H", vbr, 0x0B, 512)
        vbr[0x0D] = 4
        struct.pack_into("<H", vbr, 0x0E, 32)
        vbr[0x10] = 2
        struct.pack_into("<I", vbr, 0x20, 128)
        struct.pack_into("<I", vbr, 0x24, 16)
        struct.pack_into("<I", vbr, 0x2C, 2)
        vbr[0x52:0x5A] = b"FAT32   "
        vbr[510:512] = b"\x55\xaa"
        buf[64 * 512:65 * 512] = vbr
        buf[(64 + 6) * 512:(64 + 7) * 512] = vbr

        wiped_mbr = DummyDisk(bytes(buf), total_size=len(buf))
        wiped_mbr.partition = lambda base_lba=0: None
        wiped_mbr.sector = lambda lba, size=512: bytes(buf[lba * size:(lba + 1) * size])
        rec_parts = parse_mod.scan(wiped_mbr)
        self.assertEqual(len(rec_parts), 1)
        self.assertEqual(rec_parts[0]["scheme"], "RECOVERED")
        self.assertEqual(rec_parts[0]["start_lba"], 64)
        self.assertEqual(rec_parts[0]["fs"], "FAT32")

        gpt_buf = bytearray(100 * 512)
        gpt_hdr = bytearray(512)
        gpt_hdr[:8] = b"EFI PART"
        struct.pack_into("<Q", gpt_hdr, 0x48, 66)
        struct.pack_into("<I", gpt_hdr, 0x50, 128)
        struct.pack_into("<I", gpt_hdr, 0x54, 128)
        gpt_buf[99 * 512:100 * 512] = gpt_hdr
        gpt_ent = bytearray(128)
        gpt_ent[:16] = b"\x02" * 16
        struct.pack_into("<Q", gpt_ent, 0x20, 34)
        struct.pack_into("<Q", gpt_ent, 0x28, 65)
        gpt_buf[66 * 512:66 * 512 + 128] = gpt_ent
        wiped_gpt = DummyDisk(bytes(gpt_buf), total_size=len(gpt_buf))
        wiped_gpt.partition = lambda base_lba=0: None
        wiped_gpt.sector = lambda lba, size=512: bytes(gpt_buf[lba * size:(lba + 1) * size])
        b_parts = parse_mod.scan(wiped_gpt)
        self.assertEqual(len(b_parts), 1)
        self.assertEqual(b_parts[0]["scheme"], "GPT_BACKUP")
        self.assertEqual(b_parts[0]["start_lba"], 34)

        f32_buf = bytearray(32 * 512)
        vbr_custom = bytearray(vbr)
        struct.pack_into("<H", vbr_custom, 0x32, 12)
        f32_buf[12 * 512:13 * 512] = vbr_custom
        f32_disk = DummyDisk(bytes(f32_buf), total_size=len(f32_buf))
        f32_disk.sector = lambda lba, size=512: bytes(f32_buf[lba * size:(lba + 1) * size])
        f32_info = detect_mod.detect(f32_disk)
        self.assertEqual(f32_info["fs"], "FAT32")
        self.assertEqual(f32_info["recovered"], "backup_vbr_12")

        ntfs_buf = bytearray(32 * 512)
        nvbr = bytearray(512)
        nvbr[0:3] = b"\xEB\x52\x90"
        nvbr[3:11] = b"NTFS    "
        struct.pack_into("<H", nvbr, 0x0B, 512)
        nvbr[0x0D] = 8
        struct.pack_into("<Q", nvbr, 0x28, 31)
        struct.pack_into("<q", nvbr, 0x30, 2)
        nvbr[510:512] = b"\x55\xaa"
        ntfs_buf[31 * 512:32 * 512] = nvbr
        ntfs_disk = DummyDisk(bytes(ntfs_buf), total_size=len(ntfs_buf))
        ntfs_disk.sector = lambda lba, size=512: bytes(ntfs_buf[lba * size:(lba + 1) * size])
        ntfs_info = detect_mod.detect(ntfs_disk)
        self.assertEqual(ntfs_info["fs"], "NTFS")
        self.assertEqual(ntfs_info["recovered"], "backup_vbr_end")

        sdet_buf = bytearray(200 * 512)
        for lba, cid, fname in [(100, 5, b"ALPHA   TXT"), (112, 8, b"BETA    TXT")]:
            sec = bytearray(512)
            sec[0:11] = b".          "
            sec[11] = 0x10
            struct.pack_into("<H", sec, 0x1A, cid)
            sec[32:43] = b"..         "
            sec[43] = 0x10
            sec[64:75] = fname
            sec[75] = 0x20
            struct.pack_into("<H", sec, 64 + 0x1A, cid + 1)
            struct.pack_into("<I", sec, 64 + 0x1C, 128)
            sdet_buf[lba * 512:(lba + 1) * 512] = sec
        sdet_disk = DummyDisk(bytes(sdet_buf), total_size=len(sdet_buf))
        sdet_disk.sector = lambda lba, size=512: bytes(sdet_buf[lba * size:(lba + 1) * size])
        sdet_disk.cluster = lambda c, dlba, spc=4, bps=512: bytes(sdet_buf[(dlba + (c - 2) * spc) * bps:(dlba + (c - 1) * spc) * bps])
        sdet_info = detect_mod.detect(sdet_disk)
        self.assertEqual(sdet_info["recovered"], "sdet_geometry")
        self.assertEqual(sdet_info["spc"], 4)
        self.assertEqual(sdet_info["data_lba"], 88)
        sdet_items = router_mod.scan(sdet_disk, sdet_info)
        names = {it["name"] for it in sdet_items}
        self.assertIn("ALPHA.TXT", names)
        self.assertIn("BETA.TXT", names)


if __name__ == "__main__":
    unittest.main(verbosity=2)
