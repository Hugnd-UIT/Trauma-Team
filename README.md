<h1 align="center">Trauma Team</h1>

<p align="center">
  <strong>LLM-driven Windows disk recovery for NTFS and FAT12/16/32</strong><br>
  Where lost data finds its way back.
</p>

<p align="center">
  <a href="requirements.txt"><img src="https://img.shields.io/badge/Python-3.10%2B-3776ab?style=flat-square" alt=""></a>
  <a href="#architecture"><img src="https://img.shields.io/badge/Filesystems-FAT12%20%7C%20FAT16%20%7C%20FAT32%20%7C%20NTFS-2496ed?style=flat-square" alt=""></a>
  <a href="#architecture"><img src="https://img.shields.io/badge/Partitions-MBR%20%7C%20GPT%20%7C%20Raw-ef4444?style=flat-square" alt=""></a>
  <a href="#file-types"><img src="https://img.shields.io/badge/Formats-22%20Supported-f97316?style=flat-square" alt=""></a>
  <a href="#architecture"><img src="https://img.shields.io/badge/LLM-ReAct%20agent-8b5cf6?style=flat-square" alt=""></a>
</p>

<p align="center">
  <img src="./docs/assets/banner.gif" alt="" width="100%">
</p>

<p align="center">
  <a href="#introduction"><strong>Introduction</strong></a> ·
  <a href="#architecture"><strong>Architecture</strong></a> ·
  <a href="#quick-start"><strong>Quick start</strong></a> ·
  <a href="#file-types"><strong>File types</strong></a> ·
  <a href="#results"><strong>Results</strong></a>
</p>

---

## Introduction

<p align="left">
  <img src="./docs/assets/logo.png" align="left" width="160" style="margin-right: 20px; margin-bottom: 20px; border-radius: 8px;" alt="Trauma Team logo">
  <strong>Trauma Team</strong> is an LLM-powered disk recovery system that combines intelligent reasoning with automated recovery techniques to restore deleted files and ensure data integrity.
</p>
<br clear="left"/>

## Architecture

```mermaid
flowchart LR
    A["Disk image"] --> B["Partition parser"]
    B --> C["FS detector & router"]
    C -->|"NTFS"| D["Direct run"]
    C -->|"FAT"| E["ReAct agent run"]
    C -->|"No metadata"| F["Raw carver"]   
    D --> G["Object validator"]
    E --> G
    F --> G
    G --> H["Export outputs"]
```

* **Partition parser**: Scans MBR and GPT partition tables, falling back to raw volume inspection when no partition table is present.
* **FS detector & router**: Identifies NTFS and FAT12/16/32 from boot sector metadata and routes each volume to its corresponding recovery pipeline.
* **Direct run**: Extracts deleted NTFS files directly from MFT resident attributes, non-resident data runs, mirror tables, or orphaned records.
* **ReAct agent run**: Reconstructs single-cluster and fragmented FAT files using an LLM tool-calling loop with boundary inspection and backtracking.
* **Raw carver**: Recovers binary containers and contiguous text or source files directly from unallocated bytes when filesystem metadata is absent.
* **Object validator**: Verifies syntax, archive checksums, and binary structures across all 22 supported formats before accepting recovered data.
* **Export outputs**: Saves verified files, cluster chains, logs, and multi-partition metadata reports into an isolated directory per disk image.

## Quick Start

Tested on **Windows** with python 3.10+ and any OpenAI-compatible LLM endpoint. Run the following commands from the repository root.

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Configure your LLM

```bash
cp .env.example .env
```

Edit `.env` with your endpoint, API key, and model:

```dotenv
URL="https://api.example.com/v1"
KEY="your-api-key"
MODEL="your-model"
```

### 3. Run recovery

```bash
python main.py <path/to/image.img>
```

Recovered files, cluster chains, logs, and metadata reports are saved to `outputs/<image_name>/`.

## File Types

Trauma Team supports **22 file formats** across both metadata-assisted recovery and metadata-less raw carving:

| Category | Formats | Method |
| :--- | :--- | :--- |
| **Source Code** | `.c`, `.cpp`, `.h`, `.cs`, `.go`, `.java`, `.js`, `.ts`, `.py`, `.rs` | Python `ast.parse`, bracket balance, language keywords, C vs C++ separation, statement-boundary syntax check |
| **Structured & Text** | `.json`, `.txt` | `json.loads` full parse, UTF-8 / ASCII continuity |
| **Archives & OOXML** | `.zip`, `.docx`, `.xlsx`, `.pptx` | Deflate stream decompression, per-entry CRC32, `zipfile.testzip()`, OOXML manifest classification |
| **Legacy Office** | `.doc`, `.xls`, `.ppt` | Compound header & sector shift check, full DIFAT/FAT allocated-sector completeness, UTF-16LE directory sniffing |
| **Documents & Media** | `.pdf`, `.png`, `.jpg` | PDF `obj`/`startxref`/incremental `%%EOF`; PNG chunk CRC32 + `IDAT` zlib; ISO/IEC 10918-1 JPEG Huffman MCU + DCT DC-bound + full `Pillow` decode |

## Results