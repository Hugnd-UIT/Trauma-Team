import os
import re
import sys
import logging
from pathlib import Path

if os.name == "nt":
    os.system("")

RESET = "\033[0m"
GREY = "\033[90m"
YELLOW = "\033[1;33m"
GREEN = "\033[1;32m"
RED = "\033[1;31m"
BLUE = "\033[1;34m"
CYAN = "\033[1;36m"


def fmt(record):
    # Format console line
    raw = record.getMessage()
    if raw.startswith(("╔", "║", "╚")):
        return f"{BLUE}{raw}{RESET}"

    stripped = raw.strip()
    if not stripped:
        return ""
    if stripped.startswith(("📁", "├──", "│", "└──")):
        return raw

    if raw.startswith("===") and raw.endswith("==="):
        msg = f"{CYAN}{raw}{RESET}"
    elif raw.startswith(("[!] FAILED:", "Error:")):
        msg = f"{RED}{raw}{RESET}"
    elif raw.startswith("[+] Done."):
        msg = f"{GREEN}{raw}{RESET}"
    else:
        msg = raw

    for tag, color in (("Thought:", GREEN), ("Action:", RED), ("Observation:", YELLOW)):
        if tag in msg:
            msg = msg.replace(tag, f"{color}{tag}{RESET}")

    stamp = logging.Formatter().formatTime(record, "%H:%M:%S")
    return f"\n{GREY}[{stamp}]{RESET} {msg}"


def mute(record):
    return "HTTP Request:" not in record.getMessage()


def setup(log_file=None):
    # Silence HTTP libraries
    for lib in ("httpx", "httpx2", "httpcore", "httpcore2", "openai", "urllib3"):
        logging.getLogger(lib).setLevel(logging.WARNING)

    root = logging.getLogger()
    root.setLevel(logging.INFO)
    for h in list(root.handlers):
        root.removeHandler(h)
        try:
            h.close()
        except Exception:
            pass

    # Configure console handler
    console = logging.StreamHandler(sys.stdout)
    c_fmt = logging.Formatter()
    c_fmt.format = fmt
    console.setFormatter(c_fmt)
    console.addFilter(mute)
    root.addHandler(console)

    # Configure file handler
    if log_file:
        path = Path(log_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        ansi = re.compile(r"\x1b\[[0-9;]*m")

        class FlushHandler(logging.FileHandler):
            def emit(self, rec):
                super().emit(rec)
                self.flush()

        fh = FlushHandler(path, encoding="utf-8")
        fh.addFilter(mute)

        def plain(rec):
            raw = rec.getMessage()
            if raw.startswith(("╔", "║", "╚")):
                return raw
            stripped = raw.strip()
            if not stripped:
                return ""
            if stripped.startswith(("📁", "├──", "│", "└──")):
                return raw
            stamp = logging.Formatter().formatTime(rec, "%H:%M:%S")
            return f"\n[{stamp}] {ansi.sub('', raw).lstrip()}"

        f_fmt = logging.Formatter()
        f_fmt.format = plain
        fh.setFormatter(f_fmt)
        root.addHandler(fh)

    logger = logging.getLogger("trauma-team")
    logger.setLevel(logging.INFO)
    return logger


__all__ = ["setup", "fmt", "mute"]
