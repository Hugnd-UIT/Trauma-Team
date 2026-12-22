import importlib

fat = importlib.import_module("file-systems.fat.fat-info")
fat32 = importlib.import_module("file-systems.fat.fat32-info")
ntfs = importlib.import_module("file-systems.ntfs.ntfs-info")
carver = importlib.import_module("utils.carver")


def scan(disk, info):
    # Dispatch filesystem scanner
    fs = info.get("fs", "")
    items = []
    if fs == "NTFS":
        items = ntfs.scan(disk, info)
    elif fs == "FAT32" and info.get("recovered") != "sdet_geometry":
        items = fat32.scan(disk, info)
    elif fs in ("FAT16", "FAT12", "FAT32"):
        items = fat.scan(disk, info)

    if not items:
        items = carver.carve(disk)
    return items
