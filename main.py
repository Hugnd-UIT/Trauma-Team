import os
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from src import engine
from agent.loop import recover

BANNER = """
╔══════════════════════════════════════════════════════════════════════════════════════╗
║   ▄         ██████         ▄   ████████╗██████╗  █████╗ ██╗   ██╗███╗   ███╗ █████╗  ║
║   ██▄▄      ██████       ▄██   ╚══██╔══╝██╔══██╗██╔══██╗██║   ██║████╗ ████║██╔══██╗ ║
║   █████▄    ██████    ▄█████      ██║   ██████╔╝███████║██║   ██║██╔████╔██║███████║ ║
║   ████████▄ ██████ ▄▄███████      ██║   ██╔══██╗██╔══██║██║   ██║██║╚██╔╝██║██╔══██║ ║
║    ▀▀█████████████████████▀       ██║   ██║  ██║██║  ██║╚██████╔╝██║ ╚═╝ ██║██║  ██║ ║
║       ▀████████████████▀          ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝ ║
║          ▀██████████▀▀                                                               ║
║          ▄██████████▄▄                 ████████╗███████╗ █████╗ ███╗   ███╗          ║
║       ▄████████████████▄               ╚══██╔══╝██╔════╝██╔══██╗████╗ ████║          ║
║    ▄▄█████████████████████▄               ██║   █████╗  ███████║██╔████╔██║          ║
║   ████████▀ ██████ ▀▀███████              ██║   ██╔══╝  ██╔══██║██║╚██╔╝██║          ║
║   █████▀    ██████    ▀█████              ██║   ███████╗██║  ██║██║ ╚═╝ ██║          ║
║   ██▀▀      ██████       ▀██              ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝          ║
║   ▀         ██████         ▀                                                         ║
╚══════════════════════════════════════════════════════════════════════════════════════╝
"""

MODES = {
    "--native": "native",
    "--naive": "native",
    "--carver": "carver",
    "--no-llm-with-ml": "no-llm-with-ml",
    "--with-llm-no-ml": "with-llm-no-ml",
    "--llm-ml": "llm-ml",
}


def env():
    # Load .env variables
    if os.path.exists(".env"):
        with open(".env", "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, val = line.split("=", 1)
                    os.environ.setdefault(key.strip(), val.strip())


def run(img, mode="full"):
    env()
    engine.run(img, mode=mode, banner=BANNER)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python main.py <disk_image> [--native|--carver|--no-llm-with-ml|--with-llm-no-ml|--llm-ml]")
        sys.exit(1)

    img_arg = None
    mode_arg = "full"

    for arg in sys.argv[1:]:
        if arg in MODES:
            mode_arg = MODES[arg]
        elif not arg.startswith("--"):
            img_arg = arg

    if not img_arg:
        print("Usage: python main.py <disk_image> [--native|--carver|--no-llm-with-ml|--with-llm-no-ml|--llm-ml]")
        sys.exit(1)

    run(img_arg, mode=mode_arg)