import os
import sys
import shutil
import hashlib
import unittest
import importlib
import io
import struct
import zipfile

project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

disk_read = importlib.import_module("tools.disk-read")
hex_search = importlib.import_module("tools.hex-search")
file_valid = importlib.import_module("tools.file-valid")
file_read = importlib.import_module("tools.file-read")
file_export = importlib.import_module("tools.file-export")


class TestTools(unittest.TestCase):

    def setUp(self):
        self.temp_dir = "tests_tools_scratch"
        os.makedirs(self.temp_dir, exist_ok=True)
        self.dummy_disk_path = os.path.join(self.temp_dir, "virtual_disk.bin")

        dummy_content = b"FORENSIC_HEADER_TEST\n" + b"X" * 2000
        with open(self.dummy_disk_path, "wb") as f:
            f.write(dummy_content)

    def tearDown(self):
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_disk_read_capabilities(self):
        disk = disk_read.Disk(self.dummy_disk_path)
        self.assertEqual(disk.size(), os.path.getsize(self.dummy_disk_path))

        header_bytes = disk.read(0, 20)
        self.assertEqual(header_bytes, b"FORENSIC_HEADER_TEST")

        empty_read = disk.read(99999, 512)
        self.assertEqual(empty_read, b"")
        disk.close()

    def test_hex_search_entropy_and_pattern(self):
        zero_bytes = b"\x00" * 512
        self.assertEqual(hex_search.entropy(zero_bytes), 0.0)

        c_code_sample = b"int main() { printf('Trauma Team'); return 0; }\n" * 10
        calc_entropy = hex_search.entropy(c_code_sample)
        self.assertGreaterEqual(calc_entropy, 3.2)
        self.assertLessEqual(calc_entropy, 6.5)

        disk = disk_read.Disk(self.dummy_disk_path)
        hits = hex_search.find(disk, "HEADER", limit=1)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0], 9)
        disk.close()

    def test_file_validation_syntax(self):
        valid_bracket_code = "void init{ if (1) { return; } }"
        is_ok, err = file_valid.brackets(valid_bracket_code)
        self.assertTrue(is_ok)

        unmatched_bracket = "void error{ return; } }"
        is_ok, err = file_valid.brackets(unmatched_bracket)
        self.assertFalse(is_ok)
        self.assertIn("Unmatched", err)

        valid_python = b"def calculate(value):\n    return value * 2\n"
        py_ok, _ = file_valid.validate(valid_python, "py")
        self.assertTrue(py_ok)

        valid_c = b"int compute(int x) { return x + 1; }"
        c_ok, _ = file_valid.validate(valid_c, "c")
        self.assertTrue(c_ok)

        cpp_code = b"namespace Trauma { class Worker { public: int id; }; }"
        c_with_cpp_ok, _ = file_valid.validate(cpp_code, "c")
        self.assertFalse(c_with_cpp_ok)
        cpp_ok, _ = file_valid.validate(cpp_code, "cpp")
        self.assertTrue(cpp_ok)

    def test_file_export_payload_and_hash(self):
        test_payload = b"int main() { return 0; }\n" + b"\x00" * 200
        target_size = 25
        out_directory = os.path.join(self.temp_dir, "recovered")

        result = file_export.save(
            data=test_payload,
            name="_TARGET.C",
            size=target_size,
            out_dir=out_directory,
            chain=[10, 12]
        )

        self.assertEqual(result.get("status"), "ok")
        self.assertEqual(result.get("size"), target_size)

        expected_slice = test_payload[:target_size]
        expected_sha = hashlib.sha256(expected_slice).hexdigest()
        self.assertEqual(result.get("sha256"), expected_sha)
        self.assertTrue(os.path.exists(os.path.join(self.temp_dir, "chain.json")))

    def test_binary_format_validation(self):
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w") as zf:
            zf.writestr("word/document.xml", "<w:p>test</w:p>")
        docx_bytes = bio.getvalue()
        ok_zip, _ = file_valid.zip_ok(docx_bytes)
        self.assertTrue(ok_zip)
        ok_docx, _ = file_valid.validate(docx_bytes, "docx")
        self.assertTrue(ok_docx)

        png_bytes = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 0) + b"IEND\xaeB`\x82"
        ok_png, _ = file_valid.png(png_bytes)
        self.assertTrue(ok_png)

        jpg_bytes = b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xFF\xD9"
        ok_jpg, _ = file_valid.jpg(jpg_bytes)
        self.assertTrue(ok_jpg)

        pdf_bytes = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n"
        ok_pdf, _ = file_valid.pdf(pdf_bytes)
        self.assertTrue(ok_pdf)

        ole_bytes = bytearray(1024)
        ole_bytes[:8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"
        struct.pack_into("<H", ole_bytes, 0x1E, 9)
        ok_ole, _ = file_valid.ole(bytes(ole_bytes))
        self.assertTrue(ok_ole)

    def test_file_read_execution(self):
        disk = disk_read.Disk(self.dummy_disk_path)
        info = {"data_lba": 0, "spc": 1, "bps": 512}

        res_tail = file_read.execute(disk, info, {"chain": [2], "mode": "tail", "count": 1})
        self.assertIn("File content of clusters [2]", res_tail)

        res_head = file_read.execute(disk, info, {"chain": [2, 3], "mode": "head", "count": 1})
        self.assertIn("File content of clusters [2]", res_head)

        res_range = file_read.execute(disk, info, {"chain": [2, 3, 4], "mode": "range", "start_cluster": 2, "end_cluster": 3})
        self.assertIn("File content of clusters [2, 3]", res_range)

        res_err = file_read.execute(disk, info, {"chain": []})
        self.assertIn("Error: chain is empty", res_err)

        disk.close()

    def test_parse_chain_flat_vs_range(self):
        self.assertEqual(file_valid.parse({"chain": [263, 266]}, fallback=[263]), [263, 266])
        self.assertEqual(file_valid.parse({"chain": [[263, 266]]}, fallback=[263]), [263, 264, 265, 266])
        self.assertEqual(file_valid.parse({"range": [263, 266]}, fallback=[263]), [263, 264, 265, 266])
        self.assertEqual(file_valid.parse({"chain": [[105, 107], [203, 204]]}, fallback=[105]), [105, 106, 107, 203, 204])
        self.assertEqual(file_valid.parse({"chain": "263..266"}, fallback=[263]), [263, 264, 265, 266])

    def test_jpg_deep_huffman_validation(self):
        jpg_path = os.path.join(project_root, "tests", "data", "images", "tests.jpg")
        with open(jpg_path, "rb") as f:
            orig = f.read()

        ok_orig, _ = file_valid.jpg(orig)
        self.assertTrue(ok_orig)

        chunks = [orig[i:i + 4096] for i in range(0, len(orig), 4096)]
        for i in range(1, len(chunks) - 2):
            swapped = list(chunks)
            swapped[i], swapped[i + 1] = swapped[i + 1], swapped[i]
            ok_swap, _ = file_valid.jpg(b"".join(swapped))
            self.assertFalse(ok_swap)

        ok_prefix_bad, _ = file_valid.jpg(chunks[0] + chunks[1] + chunks[3], complete=False)
        self.assertFalse(ok_prefix_bad)
        ok_prefix_good, _ = file_valid.jpg(chunks[0] + chunks[1] + chunks[2], complete=False)
        self.assertTrue(ok_prefix_good)

    def test_ole_and_pdf_deep_carving_and_validation(self):
        carver = importlib.import_module("utils.carver")

        xls_path = os.path.join(project_root, "tests", "data", "tests.xls")
        with open(xls_path, "rb") as f:
            xls_bytes = f.read()
        ok_xls_full, _ = file_valid.ole(xls_bytes)
        self.assertTrue(ok_xls_full)
        ok_xls_trunc, _ = file_valid.ole(xls_bytes[:9216])
        self.assertFalse(ok_xls_trunc)
        sz_trunc, ext_trunc = carver.ole(xls_bytes[:524288], 0)
        self.assertIsNone(sz_trunc)
        sz_full, ext_full = carver.ole(xls_bytes, 0)
        self.assertEqual(sz_full, len(xls_bytes))
        self.assertEqual(ext_full, "xls")

        ppt_path = os.path.join(project_root, "tests", "data", "tests.ppt")
        with open(ppt_path, "rb") as f:
            ppt_bytes = f.read()
        sz_ppt, ext_ppt = carver.ole(ppt_bytes, 0)
        self.assertEqual(sz_ppt, len(ppt_bytes))
        self.assertEqual(ext_ppt, "ppt")

        pdf_path = os.path.join(project_root, "tests", "data", "docs", "tests.pdf")
        with open(pdf_path, "rb") as f:
            pdf_bytes = f.read()
        ok_pdf_full, _ = file_valid.pdf(pdf_bytes)
        self.assertTrue(ok_pdf_full)
        sz_pdf = carver.pdf(pdf_bytes + b"\x00" * 64 + b"%PDF-1.4\n%%EOF", 0)
        self.assertEqual(sz_pdf, len(pdf_bytes))

    def test_treesitter_ast_and_confidence_verify(self):
        broken_c = b"int main() { int = ; return 0; }\n"
        ok_bad, err_bad, meta_bad = file_valid.verify(broken_c, "c")
        self.assertFalse(ok_bad)
        self.assertIn("AST", err_bad)
        self.assertEqual(meta_bad["confidence"], 0.0)

        valid_c = b"int main() {\n    int x = 1;\n    return x;\n}\n"
        ok_c, _, meta_c = file_valid.verify(valid_c, "c")
        self.assertTrue(ok_c)
        self.assertEqual(meta_c["confidence"], 1.0)
        self.assertEqual(meta_c["oracle"], "tree-sitter-c")

        good_prefix = b"int a() {\n    int x = 1;\n    return x;\n}\nint b() {\n    int y = "
        ok_pre, _ = file_valid.partial(good_prefix, "c")
        self.assertTrue(ok_pre)

        bad_interior = b"int a() {\n    int = ;\n    return 0;\n}\nint b() {\n    int y = 2;\n    return y;\n}\n"
        ok_int, _ = file_valid.partial(bad_interior, "c")
        self.assertFalse(ok_int)

        ok_txt, _, meta_txt = file_valid.verify(b"hello world\n", "txt")
        self.assertTrue(ok_txt)
        self.assertEqual(meta_txt["confidence"], 0.7)

    def test_ml_scorer_features_matrix_and_rank(self):
        scorer = importlib.import_module("tools.hex-score")
        ev = importlib.import_module("model.eval")
        c1 = (b"int compute(int a, int b) {\n    return a + b;\n}\n" * 90)[:4096]
        c2 = (b"int helper(int x) {\n    return compute(x, 1);\n}\n" * 90)[:4096]
        noise = bytes((i * 73 + 19) % 256 for i in range(4096))

        vec = ev.features(c1, c2, "c")
        self.assertEqual(len(vec), 30)
        self.assertGreater(scorer.score(c1, c2, "c"), scorer.score(c1, noise, "c"))

        ranked = scorer.rank(c1, [(10, noise), (11, c2)], "c")
        self.assertEqual(ranked[0]["cluster"], 11)
        self.assertIn("ncd", ranked[0])
        self.assertIn("bigram", ranked[0])

        mat = scorer.matrix([c1, c2, noise], "c")
        self.assertEqual(mat.shape, (3, 3))
        self.assertGreater(mat[0, 1], mat[0, 2])

    def test_joint_conflict_aware_solver(self):
        solver = importlib.import_module("tools.stream-solve")
        csize = 512

        def pad(text, trailing_null=False):
            b = text.encode("utf-8")
            if trailing_null:
                return b + b"\x00" * (csize - len(b))
            fill = b"    z = 0\n"
            while len(b) + len(fill) < csize:
                b += fill
            return b + b" " * (csize - len(b) - 1) + b"\n"

        a0 = pad("try:\n    alpha_val = 1\n")
        contested = pad("except ValueError:\n    alpha_val = 2\n")
        b0 = pad("try:\n    beta_val = 1\n")
        a1 = pad("    alpha_val += 1\n")
        a2 = pad("except Exception:\n    alpha_val = 3\n", trailing_null=True)
        b2 = pad("    beta_val += 3\n", trailing_null=True)

        img_path = os.path.join(self.temp_dir, "conflict_fat.bin")
        with open(img_path, "wb") as f:
            f.write(a0 + contested + b0 + a1 + a2 + b2)

        info = {"data_lba": 0, "spc": 1, "bps": 512, "csize": csize}
        alpha_item = {"name": "alpha.py", "path": "/alpha.py", "cluster": 2, "size": 1024 + len("except Exception:\n    alpha_val = 3\n"), "lang": "py"}
        beta_item = {"name": "beta.py", "path": "/beta.py", "cluster": 4, "size": 1024 + len("    beta_val += 3\n"), "lang": "py"}

        with disk_read.Disk(img_path) as disk:
            a_pay_seq, a_ch_seq, a_st_seq = solver.solve(disk, info, alpha_item, locked={4: "/beta.py"})
            self.assertEqual(a_st_seq, "ok")
            seq_locked = {c: "/alpha.py" for c in a_ch_seq}
            _, _, b_st_seq = solver.solve(disk, info, beta_item, locked=seq_locked)

            jres = solver.joint(disk, info, [alpha_item, beta_item], active_locked={})
            self.assertIn("/alpha.py", jres)
            self.assertIn("/beta.py", jres)
            ap, ac, ast_st = jres["/alpha.py"]
            bp, bc, bst_st = jres["/beta.py"]
            self.assertIn(ast_st, ("ok", "joint"))
            self.assertIn(bst_st, ("ok", "joint"))
            self.assertTrue(set(ac).isdisjoint(set(bc)))
            self.assertEqual(ac, [2, 5, 6])
            self.assertEqual(bc, [4, 3, 7])
            self.assertEqual(ap, (a0 + a1 + a2)[:alpha_item["size"]])
            self.assertEqual(bp, (b0 + contested + b2)[:beta_item["size"]])
            self.assertNotEqual(b_st_seq, "ok")
            self.assertEqual(ast_st, "joint")

    def test_bidirectional_partial_overwrite_salvage(self):
        solver = importlib.import_module("tools.stream-solve")
        csize = 4096
        info = {"data_lba": 0, "spc": 8, "bps": 512, "csize": csize}

        jpg_path = os.path.join(project_root, "tests", "data", "images", "tests.jpg")
        with open(jpg_path, "rb") as f:
            jpg_raw = f.read()
        needed = (len(jpg_raw) + csize - 1) // csize
        padded = jpg_raw + b"\x00" * (needed * csize - len(jpg_raw))
        clusters = [padded[i * csize:(i + 1) * csize] for i in range(needed)]
        noise = bytes((i * 73 + 19) % 256 for i in range(csize))

        mid_clusters = list(clusters)
        mid_clusters[3] = noise
        mid_clusters[4] = noise
        img_mid = os.path.join(self.temp_dir, "salvage_jpg_mid.bin")
        with open(img_mid, "wb") as f:
            f.write(b"".join(mid_clusters) + b"\x00" * (csize * 2))

        item_jpg = {"name": "tests.jpg", "path": "/tests.jpg", "cluster": 2, "size": len(jpg_raw), "lang": "jpg"}
        with disk_read.Disk(img_mid) as disk:
            sal = solver.salvage(disk, info, item_jpg, locked={})
        self.assertIsNotNone(sal)
        self.assertEqual(sal["gap_slots"], [3, 4])
        self.assertGreaterEqual(sal["recovery_rate"], 0.75)
        for i, cid in enumerate(sal["slots"]):
            if cid is not None:
                self.assertEqual(sal["payload"][i * csize:min(len(jpg_raw), (i + 1) * csize)], jpg_raw[i * csize:min(len(jpg_raw), (i + 1) * csize)])

        head_clusters = list(clusters)
        head_clusters[0] = b"\x00" * csize
        img_head = os.path.join(self.temp_dir, "salvage_jpg_head.bin")
        with open(img_head, "wb") as f:
            f.write(b"".join(head_clusters) + b"\x00" * (csize * 2))
        with disk_read.Disk(img_head) as disk:
            sal_h = solver.salvage(disk, info, item_jpg, locked={})
        self.assertIsNotNone(sal_h)
        self.assertEqual(sal_h["head_chain"], [])
        self.assertEqual(sal_h["gap_slots"], [0])
        self.assertEqual(len(sal_h["tail_chain"]), needed - 1)

        c_lines = [f"int fn_{i}(int x) {{\n    int acc = x + {i};\n    return acc * 2;\n}}\n" for i in range(650)]
        c_raw = "".join(c_lines).encode("utf-8")[:40000]
        c_needed = (len(c_raw) + csize - 1) // csize
        c_pad = c_raw + b"\x00" * (c_needed * csize - len(c_raw))
        c_clusters = [c_pad[i * csize:(i + 1) * csize] for i in range(c_needed)]
        prose = (b"The quick brown fox jumps over the lazy dog near the quiet river bank.\n" * 80)[:csize]
        c_clusters[4] = prose
        c_clusters[5] = prose
        img_c = os.path.join(self.temp_dir, "salvage_c_mid.bin")
        with open(img_c, "wb") as f:
            f.write(b"".join(c_clusters) + b"\x00" * (csize * 2))
        item_c = {"name": "mod.c", "path": "/mod.c", "cluster": 2, "size": len(c_raw), "lang": "c"}
        with disk_read.Disk(img_c) as disk:
            sal_c = solver.salvage(disk, info, item_c, locked={})
        self.assertIsNotNone(sal_c)
        self.assertEqual(sal_c["gap_slots"], [4, 5])
        self.assertGreaterEqual(sal_c["recovery_rate"], 0.78)
        for i, cid in enumerate(sal_c["slots"]):
            if cid is not None:
                self.assertEqual(sal_c["payload"][i * csize:min(len(c_raw), (i + 1) * csize)], c_raw[i * csize:min(len(c_raw), (i + 1) * csize)])

        img_zero = os.path.join(self.temp_dir, "salvage_zero.bin")
        with open(img_zero, "wb") as f:
            f.write(b"\x00" * (csize * 12))
        with disk_read.Disk(img_zero) as disk:
            self.assertIsNone(solver.salvage(disk, info, item_c, locked={}))

    def test_zero_fabrication_proof_and_tamper_detection(self):
        proof = importlib.import_module("src.proof")
        verifier = importlib.import_module("verify")
        solver = importlib.import_module("tools.stream-solve")
        csize = 512
        info = {"fs": "FAT16", "data_lba": 0, "spc": 1, "bps": 512, "csize": csize}

        c2 = (b"int f0(int x) { return x + 1; }\n" * 16)[:csize]
        c3 = b"X" * csize
        c4 = (b"int f1(int x) { return f0(x); }\n" * 10)[:250] + b"\x00" * (csize - 250)
        img_path = os.path.join(self.temp_dir, "proof_disk.bin")
        with open(img_path, "wb") as f:
            f.write(c2 + c3 + c4)

        out_root = os.path.join(self.temp_dir, "proof_out")
        rec_dir = os.path.join(out_root, "recovered")
        item = {"name": "a.c", "path": "/a.c", "cluster": 2, "size": 512 + 250, "lang": "c"}
        res = file_export.save(c2 + c4, "a.c", size=item["size"], out_dir=rec_dir, chain=[2, 4])
        res["partition"] = "Partition 1"

        with disk_read.Disk(img_path) as disk:
            ent = proof.entry(disk, info, item, res, "solver", status="complete", chain=[2, 4], verification={"oracle": "tree-sitter-c", "confidence": 1.0}, out_root=out_root)
        self.assertEqual(len(ent["extents"]), 2)
        self.assertEqual(len(ent["decisions"]), 1)
        self.assertEqual(ent["decisions"][0]["from"], 2)
        self.assertEqual(ent["decisions"][0]["to"], 4)

        pfile = proof.write(img_path, [ent], out_root)
        ok, checks = verifier.verify(img_path, pfile)
        self.assertTrue(ok)
        self.assertEqual(len(checks), 1)
        self.assertTrue(checks[0]["proven"])

        with open(res["path"], "r+b") as f:
            b0 = f.read(1)
            f.seek(0)
            f.write(bytes([b0[0] ^ 0xFF]))
        ok_t, checks_t = verifier.verify(img_path, pfile)
        self.assertFalse(ok_t)
        self.assertFalse(checks_t[0]["proven"])

        with open(res["path"], "r+b") as f:
            f.seek(0)
            f.write(b0)
        with open(img_path, "r+b") as f:
            f.seek(10)
            f.write(b"\xFF")
        ok_img, checks_img = verifier.verify(img_path, pfile)
        self.assertFalse(ok_img)
        self.assertIn("Disk image mismatch", checks_img[0]["reason"])

        jpg_path = os.path.join(project_root, "tests", "data", "images", "tests.jpg")
        with open(jpg_path, "rb") as f:
            jpg_raw = f.read()
        jcsize = 4096
        jinfo = {"fs": "FAT16", "data_lba": 0, "spc": 8, "bps": 512, "csize": jcsize}
        needed = (len(jpg_raw) + jcsize - 1) // jcsize
        jpad = jpg_raw + b"\x00" * (needed * jcsize - len(jpg_raw))
        jcs = [jpad[i * jcsize:(i + 1) * jcsize] for i in range(needed)]
        jcs[3] = bytes((i * 73 + 19) % 256 for i in range(jcsize))
        jimg = os.path.join(self.temp_dir, "proof_partial.bin")
        with open(jimg, "wb") as f:
            f.write(b"".join(jcs))
        jitem = {"name": "p.jpg", "path": "/p.jpg", "cluster": 2, "size": len(jpg_raw), "lang": "jpg"}
        jroot = os.path.join(self.temp_dir, "proof_part_out")
        with disk_read.Disk(jimg) as disk:
            sal = solver.salvage(disk, jinfo, jitem, locked={})
            jres = file_export.save(sal["payload"], "p.jpg", size=len(jpg_raw), out_dir=os.path.join(jroot, "partial"), chain=sal["slots"])
            jres["gap_slots"] = sal["gap_slots"]
            jent = proof.entry(disk, jinfo, jitem, jres, "salvage", status="partial", slots=sal["slots"], out_root=jroot)
        jpfile = proof.write(jimg, [jent], jroot)
        ok_p, checks_p = verifier.verify(jimg, jpfile)
        self.assertTrue(ok_p)
        self.assertTrue(checks_p[0]["proven"])
        self.assertEqual(checks_p[0]["status"], "partial")

        ok_unk, _ = file_valid.validate(b"random bytes", "code")
        self.assertFalse(ok_unk)
        ok_raw, _, meta_raw = file_valid.verify(b"random bytes", "raw")
        self.assertTrue(ok_raw)
        self.assertEqual(meta_raw["confidence"], 0.0)

        import json
        with open(jpfile, "r", encoding="utf-8") as f:
            pdoc = json.load(f)
        pdoc["files"].append(dict(pdoc["files"][0]))
        ov_path = os.path.join(jroot, "proof_overlap.json")
        with open(ov_path, "w", encoding="utf-8") as f:
            json.dump(pdoc, f)
        ok_ov, checks_ov = verifier.verify(jimg, ov_path)
        self.assertFalse(ok_ov)
        self.assertIn("Overlapping", checks_ov[1]["reason"])

        with open(jpfile, "r", encoding="utf-8") as f:
            pdoc2 = json.load(f)
        pdoc2["files"][0]["extents"] = [{"type": "gap", "length": pdoc2["files"][0]["size"]}]
        gap_path = os.path.join(jroot, "proof_allgap.json")
        with open(gap_path, "w", encoding="utf-8") as f:
            json.dump(pdoc2, f)
        ok_gap, checks_gap = verifier.verify(jimg, gap_path)
        self.assertFalse(ok_gap)
        self.assertIn("Zero disk-backed", checks_gap[0]["reason"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
