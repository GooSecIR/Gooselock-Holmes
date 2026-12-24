"""Built-in text/document/email extraction for ingest artifacts."""
import html
import re
import zipfile
import xml.etree.ElementTree as ET
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path

from . import classify, db, runner

MAX_TEXT_CHARS = 2_000_000
MAX_PDF_PAGES = 2000
MAX_EMAIL_ATTACHMENT_BYTES = 100 * 1024 * 1024

DOCUMENT_KINDS = {"pdf", "docx", "pptx", "odt", "odp", "email"}
PDF_EXT = {".pdf"}
DOCX_EXT = {".docx", ".docm"}
PPTX_EXT = {".pptx", ".pptm"}
ODF_TEXT_EXT = {".odt"}
ODF_PRES_EXT = {".odp"}
EMAIL_EXT = {".eml", ".msg"}


class _HTMLText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        if t in ("script", "style"):
            self._skip += 1
        elif t in ("br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"):
            self.parts.append("\n")

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in ("script", "style") and self._skip:
            self._skip -= 1
        elif t in ("p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"):
            self.parts.append("\n")

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)

    def text(self):
        raw = "".join(self.parts)
        lines = [re.sub(r"[ \t]+", " ", x).strip() for x in raw.splitlines()]
        return "\n".join(x for x in lines if x).strip()


def html_to_text(value):
    if not value:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    parser = _HTMLText()
    try:
        parser.feed(str(value))
        return parser.text()
    except Exception:
        return html.unescape(re.sub(r"<[^>]+>", " ", str(value)))


def _clip(text, limit=MAX_TEXT_CHARS):
    text = str(text or "")
    if len(text) > limit:
        return text[:limit] + f"\n\n[truncated at {limit} characters]"
    return text


def _safe_name(name, fallback="attachment.bin"):
    name = Path(str(name or fallback)).name
    name = re.sub(r"[^A-Za-z0-9._ -]", "_", name).strip(".")
    return name[:180] or fallback


def _unique_path(directory, name):
    target = directory / name
    i = 1
    while target.exists():
        target = directory / f"{Path(name).stem}-{i}{Path(name).suffix}"
        i += 1
    return target


def extract_pdf_text(path):
    from pypdf import PdfReader

    reader = PdfReader(str(path))
    lines = ["=== PDF ==="]
    try:
        meta = reader.metadata or {}
        for key in ("/Title", "/Author", "/Subject", "/Creator", "/Producer", "/CreationDate", "/ModDate"):
            if meta.get(key):
                lines.append(f"{key.lstrip('/')}: {meta.get(key)}")
    except Exception:
        pass
    try:
        if reader.is_encrypted:
            try:
                reader.decrypt("")
            except Exception:
                lines.append("[PDF is encrypted; text extraction may be unavailable. OCR may require a decrypted copy.]")
    except Exception:
        pass
    pages = []
    try:
        page_count = len(reader.pages)
    except Exception:
        page_count = 0
    limit_pages = min(page_count, MAX_PDF_PAGES)
    for idx in range(limit_pages):
        try:
            text = reader.pages[idx].extract_text() or ""
        except Exception as exc:
            text = f"[text extraction error: {exc}]"
        pages.append(text)
        lines.append(f"\n--- Page {idx + 1} ---\n{text}")
    if page_count > limit_pages:
        lines.append(f"\n[PDF text extraction stopped at {MAX_PDF_PAGES} pages; {page_count} total pages]")
    if not any(p.strip() for p in pages):
        lines.append("\n[No extractable PDF text layer found. The OCR tool can be invoked on this PDF if needed.]")
    return _clip("\n".join(lines))


def extract_docx_text(path):
    import docx

    doc = docx.Document(str(path))
    lines = ["=== DOCX ==="]
    try:
        props = doc.core_properties
        for key in ("title", "author", "subject", "created", "modified"):
            val = getattr(props, key, None)
            if val:
                lines.append(f"{key}: {val}")
    except Exception:
        pass
    for p in doc.paragraphs:
        if p.text and p.text.strip():
            lines.append(p.text)
    for ti, table in enumerate(doc.tables, 1):
        lines.append(f"\n--- Table {ti} ---")
        for row in table.rows:
            cells = [re.sub(r"\s+", " ", c.text or "").strip() for c in row.cells]
            if any(cells):
                lines.append(" | ".join(cells))
    return _clip("\n".join(lines))


def extract_pptx_text(path):
    from pptx import Presentation

    prs = Presentation(str(path))
    lines = ["=== PPTX ==="]
    for idx, slide in enumerate(prs.slides, 1):
        lines.append(f"\n--- Slide {idx} ---")
        for shape in slide.shapes:
            try:
                if getattr(shape, "has_text_frame", False):
                    text = (shape.text_frame.text or "").strip()
                    if text:
                        lines.append(text)
                if getattr(shape, "has_table", False):
                    for row in shape.table.rows:
                        cells = [re.sub(r"\s+", " ", c.text or "").strip() for c in row.cells]
                        if any(cells):
                            lines.append(" | ".join(cells))
            except Exception:
                pass
        try:
            if slide.has_notes_slide:
                notes = (slide.notes_slide.notes_text_frame.text or "").strip()
                if notes:
                    lines.append("[Speaker notes] " + notes)
        except Exception:
            pass
    return _clip("\n".join(lines))


def extract_odf_text(path, presentation=False):
    text_ns = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
    draw_ns = "urn:oasis:names:tc:opendocument:xmlns:drawing:1.0"
    p_tag = f"{{{text_ns}}}p"
    h_tag = f"{{{text_ns}}}h"
    page_tag = f"{{{draw_ns}}}page"
    with zipfile.ZipFile(path) as zf:
        root = ET.fromstring(zf.read("content.xml"))
    lines = ["=== ODP ===" if presentation else "=== ODT ==="]
    if presentation:
        for idx, page in enumerate(root.iter(page_tag), 1):
            lines.append(f"\n--- Slide {idx} ---")
            for elem in page.iter():
                if elem.tag in (p_tag, h_tag):
                    text = "".join(elem.itertext()).strip()
                    if text:
                        lines.append(text)
    else:
        for elem in root.iter():
            if elem.tag in (p_tag, h_tag):
                text = "".join(elem.itertext()).strip()
                if text:
                    lines.append(text)
    return _clip("\n".join(lines))


def _decode_part(part):
    try:
        val = part.get_content()
        if isinstance(val, bytes):
            return val.decode(part.get_content_charset() or "utf-8", errors="replace")
        return str(val)
    except Exception:
        payload = part.get_payload(decode=True) or b""
        return payload.decode(part.get_content_charset() or "utf-8", errors="replace")


def extract_eml(path):
    msg = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
    lines = ["=== Email (EML) ==="]
    for h in ("From", "To", "Cc", "Bcc", "Reply-To", "Subject", "Date", "Message-ID", "Return-Path"):
        vals = msg.get_all(h) or []
        if vals:
            lines.append(f"{h}: {', '.join(str(v) for v in vals)}")
    plain = []
    html_parts = []
    attachments = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = part.get_content_disposition()
        filename = part.get_filename()
        if disp == "attachment" or filename:
            data = part.get_payload(decode=True) or b""
            if len(data) <= MAX_EMAIL_ATTACHMENT_BYTES:
                attachments.append((filename or "attachment.bin", data))
            continue
        if ctype == "text/plain":
            plain.append(_decode_part(part))
        elif ctype == "text/html":
            html_parts.append(html_to_text(_decode_part(part)))
    body = "\n".join(x for x in plain if x.strip()) or "\n\n".join(x for x in html_parts if x.strip())
    lines.append("\n=== Body ===\n" + (body or "[empty body]"))
    if attachments:
        lines.append("\nAttachments: " + ", ".join(n for n, _ in attachments))
    return _clip("\n".join(lines)), attachments


def extract_msg(path):
    import extract_msg

    msg = extract_msg.Message(str(path))
    try:
        lines = ["=== Email (MSG) ==="]
        for label, attr in (
            ("From", "sender"), ("To", "to"), ("Cc", "cc"), ("Bcc", "bcc"),
            ("Subject", "subject"), ("Date", "date"), ("Message-ID", "messageId"),
        ):
            val = getattr(msg, attr, None)
            if val:
                lines.append(f"{label}: {val}")
        body = getattr(msg, "body", None) or html_to_text(getattr(msg, "htmlBody", "") or "")
        lines.append("\n=== Body ===\n" + (str(body).strip() or "[empty body]"))
        attachments = []
        for i, att in enumerate(getattr(msg, "attachments", None) or [], 1):
            fname = getattr(att, "longFilename", None) or getattr(att, "shortFilename", None) or f"attachment_{i}.bin"
            data = getattr(att, "data", None)
            if isinstance(data, (bytes, bytearray)) and len(data) <= MAX_EMAIL_ATTACHMENT_BYTES:
                attachments.append((fname, bytes(data)))
        if attachments:
            lines.append("\nAttachments: " + ", ".join(n for n, _ in attachments))
        return _clip("\n".join(lines)), attachments
    finally:
        try:
            msg.close()
        except Exception:
            pass


def extract_document(case_id, dropzone_id, dz_dir, art):
    key = f"document_extract_{art['id']}"
    if db.get_meta(key):
        return
    dz_dir = Path(dz_dir)
    path = dz_dir / art["path"]
    if not path.exists() or not path.is_file():
        db.set_meta(key, "missing")
        return
    kind = art.get("kind") or classify.classify(path, art.get("path"))
    attachments = []
    try:
        if kind == "pdf":
            text = extract_pdf_text(path)
        elif kind == "docx":
            text = extract_docx_text(path)
        elif kind == "pptx":
            text = extract_pptx_text(path)
        elif kind == "odt":
            text = extract_odf_text(path, presentation=False)
        elif kind == "odp":
            text = extract_odf_text(path, presentation=True)
        elif kind == "email":
            if path.suffix.lower() == ".msg":
                text, attachments = extract_msg(path)
            else:
                text, attachments = extract_eml(path)
        else:
            text = f"[No document extractor for kind {kind}]"
        status = "ok"
    except Exception as exc:
        text = f"[Document extraction failed for {art['name']}: {exc}]"
        status = f"error:{str(exc)[:200]}"
    out_dir = dz_dir / "output" / "doc_extracts" / f"art_{art['id']}"
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = _safe_name(Path(art["name"]).stem + ".txt", "document.txt")
    text_path = out_dir / stem
    text_path.write_text(text or "", encoding="utf-8")
    rel = str(text_path.relative_to(dz_dir)).replace("\\", "/")
    try:
        runner.register_artifact(
            case_id, dropzone_id, dz_dir, text_path, kind="text", source="document",
            parent_id=art["id"], evidence_id=art.get("evidence_id"), rel_path=rel,
        )
        for filename, data in attachments:
            att_dir = out_dir / "attachments"
            att_dir.mkdir(parents=True, exist_ok=True)
            att_path = _unique_path(att_dir, _safe_name(filename))
            att_path.write_bytes(data)
            rel_a = str(att_path.relative_to(dz_dir)).replace("\\", "/")
            runner.register_artifact(
                case_id, dropzone_id, dz_dir, att_path, source="document",
                parent_id=art["id"], evidence_id=art.get("evidence_id"), rel_path=rel_a,
            )
        db.set_meta(key, status)
    except Exception as exc:
        db.set_meta(key, f"register-error:{str(exc)[:200]}")
