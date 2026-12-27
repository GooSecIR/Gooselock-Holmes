from pathlib import Path

ARCHIVE_EXT = {
    ".zip", ".7z", ".rar", ".gz", ".tar", ".tgz", ".bz", ".bz2", ".tbz", ".tbz2", ".xz", ".txz", ".cab",
}
DISK_IMAGE_EXT = {
    ".e01", ".ex01", ".l01", ".lx01", ".s01", ".aff", ".aff4", ".afd", ".ad1",
    ".raw", ".dd", ".img", ".dsk",
    ".vmdk", ".vhd", ".vhdx", ".avhdx", ".vdi", ".qcow", ".qcow2", ".hdd",
    ".iso", ".dmg", ".sparseimage",
    ".ext2", ".ext3", ".ext4", ".xfs", ".btrfs", ".squashfs", ".jffs2",
    ".cramfs", ".apfs", ".qnx6", ".vmfs", ".fat", ".vfat", ".exfat", ".ntfs", ".fs",
}
# Generic container extensions are also used by ordinary binaries/traces. Only
# classify them as images when their header actually looks like a disk/filesystem.
AMBIGUOUS_IMAGE_EXT = {".bin", ".001"}
MEMORY_EXT = {".mem", ".vmem", ".lime", ".dmp", ".crash", ".hiber", ".core"}
AMBIGUOUS_MEMORY_EXT = {".raw", ".img", ".bin", ".001"}


def _looks_like_memory_image(path):
    try:
        p = Path(path)
        if not p.is_file():
            return False
        with open(p, "rb") as fh:
            head = fh.read(4096)
    except Exception:
        return False
    if len(head) < 4:
        return False
    # LiME, Windows full/kernel/minidump crash dumps, hibernation files.
    if head[:4] in (b"EMiL", b"MDMP", b"hibr", b"HIBR"):
        return True
    if head[:8] in (b"PAGEDUMP", b"PAGEDU64"):
        return True
    # Linux ELF core dumps (e_type == ET_CORE) are memory images too.
    if head[:4] == b"\x7fELF" and len(head) >= 18:
        e_type = head[16] | (head[17] << 8)
        if e_type == 4:
            return True
    return False


def _looks_like_memory_name(name, rel=""):
    s = f"{name} {rel}".lower()
    return (
        any(tok in s for tok in ("memory", "memdump", "mem_dump", "ramdump", "ram_dump", ".lime", ".vmem"))
        or s.startswith("mem.") or s.startswith("ram.")
    )


def _looks_like_disk_image(path):
    try:
        p = Path(path)
        if not p.is_file():
            return False
        with open(p, "rb") as fh:
            head = fh.read(8192)
    except Exception:
        return False
    if len(head) < 16:
        return False
    if head[:8] == b"EVF\x09\r\n\xff\x00":
        return True
    if head[:4] in (b"QFI\xfb", b"KDMV", b"COWD", b"XFSB"):
        return True
    if head[3:11] == b"NTFS    ":
        return True
    if len(head) >= 512 and head[510:512] == b"\x55\xaa":
        return True
    if len(head) >= 520 and head[512:520] == b"EFI PART":
        return True
    if len(head) >= 1082 and head[1080:1082] == b"\x53\xef":
        return True
    if len(head) >= 0x8006 and head[0x8001:0x8006] == b"CD001":
        return True
    return False
TABLE_EXT = {".csv", ".tsv"}
SPREADSHEET_EXT = {".xlsx", ".xls", ".xlsm", ".ods"}
PDF_EXT = {".pdf"}
DOCX_EXT = {".docx", ".docm"}
PPTX_EXT = {".pptx", ".pptm"}
ODF_TEXT_EXT = {".odt"}
ODF_PRES_EXT = {".odp"}
EMAIL_EXT = {".eml", ".msg"}
SQL_DUMP_EXT = {".sql"}
JSON_EXT = {".json", ".jsonl", ".ndjson"}
SQLITE_EXT = {".sqlite", ".sqlite3", ".db", ".db3"}
ESE_EXT = {".edb", ".ese"}
EXEC_EXT = {".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".drv", ".efi", ".so", ".elf"}
SCRIPT_EXT = {".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".phar", ".asp", ".aspx", ".ashx", ".asmx", ".jsp", ".jspx", ".cgi", ".pl", ".py", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".jsp", ".war"}

HIVE_NAMES = {
    "system", "software", "sam", "security", "ntuser.dat", "usrclass.dat",
    "default", "ntuser.man", "amcache.hve", "usrclass.dat",
}


def classify(path, rel_path=None):
    p = Path(path)
    name = p.name.lower()
    rel = (rel_path or str(path)).replace("\\", "/").lower()
    ext = p.suffix.lower()

    if name == "$mft" or name.endswith("$mft") or ext == ".mft":
        return "mft"
    if name in HIVE_NAMES or ext in {".hiv", ".hive", ".reg"}:
        return "registry"
    if ext == ".evtx":
        return "evtx"
    if ext == ".evt":
        return "evtx_legacy"
    if ext == ".pf":
        return "prefetch"
    if ext == ".lnk":
        return "lnk"
    if name == "hiberfil.sys":
        return "memory_image"
    if ext in ESE_EXT or name.endswith(".edb"):
        return "ese"
    if ext in SQLITE_EXT:
        return "sqlite"
    # Volatility malfind/elf dump regions (e.g. pid.123.vad.0x...-0x....dmp)
    # are injected-memory extracts, not full memory images.
    if ("/malfind/" in rel or "\\malfind\\" in rel or rel.startswith("malfind/")) and name.endswith(".dmp"):
        return "memory_region"
    if name.endswith(".dmp") and ".vad." in name and name.startswith("pid."):
        return "memory_region"
    if ext in MEMORY_EXT:
        return "memory_image"
    if ext in AMBIGUOUS_MEMORY_EXT and _looks_like_memory_image(p):
        return "memory_image"
    if ext in DISK_IMAGE_EXT:
        if ext in AMBIGUOUS_MEMORY_EXT and not _looks_like_disk_image(p) and _looks_like_memory_name(name, rel):
            return "memory_image"
        return "disk_image"
    if ext in AMBIGUOUS_IMAGE_EXT and _looks_like_disk_image(p):
        return "disk_image"
    if ext in ARCHIVE_EXT:
        return "archive"
    if ext in SPREADSHEET_EXT:
        return "spreadsheet"
    if ext in PDF_EXT:
        return "pdf"
    if ext in DOCX_EXT:
        return "docx"
    if ext in PPTX_EXT:
        return "pptx"
    if ext in ODF_TEXT_EXT:
        return "odt"
    if ext in ODF_PRES_EXT:
        return "odp"
    if ext in EMAIL_EXT:
        return "email"
    if ext in SQL_DUMP_EXT:
        return "sql_dump"
    if ext in TABLE_EXT:
        return "table"
    if ext in JSON_EXT:
        return "json"
    if ext == ".parquet":
        return "parquet"
    if ext in EXEC_EXT:
        return "executable"
    if name == "wp-config.php" or name.endswith("wp-config.php"):
        return "wordpress_config"
    if ext in SCRIPT_EXT:
        if "uploads/" in rel or rel.startswith("uploads/") or "/uploads/" in rel:
            return "webshell_candidate"
        if "/wordpress/" in rel or rel.startswith("wordpress/") or name.endswith(".php"):
            return "web_script"
        return "script"
    if ext in {".pcap", ".pcapng"}:
        return "pcap"
    if ext in {".log", ".txt", ".xml", ".html", ".htm", ".md"}:
        return "text"
    if "winevt/logs" in rel:
        return "evtx"
    if "win32_ntds" in rel or name == "ntds.dit":
        return "ntds"
    return "unknown"
