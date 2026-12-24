#!/usr/bin/env python3
"""OCR one image or PDF artifact using Tesseract; outputs ocr.txt + ocr.json."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    params = json.loads(os.environ.get("TOOL_PARAMS_JSON", "{}") or "{}")
    inputs = json.loads(os.environ.get("TOOL_INPUTS_JSON", "[]") or "[]")
    src = Path(sys.argv[1] if len(sys.argv) > 1 else (inputs[0] if inputs else ""))
    out_txt = Path("/output/ocr.txt")
    out_json = Path("/output/ocr.json")
    language = re.sub(r"[^A-Za-z0-9+_-]", "", str(params.get("language") or "eng+deu")) or "eng"
    try:
        max_pages = max(1, min(int(params.get("max_pages") or 200), 1000))
    except Exception:
        max_pages = 200
    try:
        dpi = max(72, min(int(params.get("dpi") or 200), 600))
    except Exception:
        dpi = 200
    if not src.is_file():
        out_json.write_text(json.dumps({"error": f"input not found: {src}"}), encoding="utf-8")
        print(f"OCR input not found: {src}", file=sys.stderr)
        return 1

    def ocr_image(path):
        from PIL import Image
        import pytesseract
        with Image.open(path) as img:
            return pytesseract.image_to_string(img, lang=language)

    pages = []
    try:
        if src.suffix.lower() == ".pdf":
            from pypdf import PdfReader
            reader = PdfReader(str(src))
            total = len(reader.pages)
            limit = min(total, max_pages)
            for n in range(1, limit + 1):
                tmpdir = Path(tempfile.mkdtemp(prefix="ocr_", dir="/tmp"))
                prefix = tmpdir / "page"
                try:
                    subprocess.run(
                        ["pdftoppm", "-f", str(n), "-l", str(n), "-r", str(dpi),
                         "-png", "-singlefile", str(src), str(prefix)],
                        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                        timeout=120,
                    )
                    img = prefix.with_suffix(".png")
                    text = ocr_image(img)
                finally:
                    shutil.rmtree(tmpdir, ignore_errors=True)
                pages.append({"page": n, "text": text})
            if total > limit:
                pages.append({"page": None, "text": f"[OCR stopped at max_pages={limit}; {total} total pages]"})
        else:
            pages.append({"page": 1, "text": ocr_image(src)})
    except Exception as exc:
        out_json.write_text(json.dumps({"error": str(exc), "language": language}, indent=2), encoding="utf-8")
        print(f"OCR failed: {exc}", file=sys.stderr)
        return 1

    text = "\n\n".join(
        (f"--- Page {p['page']} ---\n" if p.get("page") is not None else "") + (p.get("text") or "")
        for p in pages
    )
    if len(text) > 5_000_000:
        text = text[:5_000_000] + "\n\n[truncated at 5000000 characters]"
    out_txt.write_text(text, encoding="utf-8")
    out_json.write_text(json.dumps({
        "input": src.name,
        "language": language,
        "dpi": dpi,
        "max_pages": max_pages,
        "pages": pages,
    }, indent=2, default=str), encoding="utf-8")
    print(f"OCR complete: {len(pages)} page(s), language={language}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
