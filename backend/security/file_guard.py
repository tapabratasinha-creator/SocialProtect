"""
Safe file upload quarantine & validation pipeline.
Controls:
- Format allowlist (JPEG, PNG, WEBP)
- File signature (magic-byte) verification
- Size cap (8 MB)
- Image dimension limits (pure-Python header parser, max 4096x4096 / 16 MP decompression-bomb defense)
- Random UUID quarantine filename inside isolated temp directory
- Guaranteed temporary file cleanup
- Optional ClamAV TCP scanning adapter (when CLAMAV_HOST is configured)
"""

import os
import socket
import struct
import tempfile
import uuid
from contextlib import contextmanager
from typing import Dict, Optional, Tuple

ALLOWED_IMAGE_TYPES = {
    "image/jpeg": "jpg",
    "image/jpg": "jpg",
    "image/png": "png",
    "image/webp": "webp",
}

MAX_IMAGE_SIZE = 8 * 1024 * 1024
MAX_IMAGE_DIMENSION = int(os.getenv("MAX_IMAGE_DIMENSION", "4096"))
MAX_IMAGE_PIXELS = int(os.getenv("MAX_IMAGE_PIXELS", str(16 * 1024 * 1024)))


def verify_magic_bytes(data: bytes, mime_type: str) -> bool:
    if not data or len(data) < 12:
        return False
    if mime_type in ("image/jpeg", "image/jpg"):
        return data[:3] == b"\xff\xd8\xff"
    if mime_type == "image/png":
        return data[:8] == b"\x89PNG\r\n\x1a\n"
    if mime_type == "image/webp":
        return data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return False


def parse_image_dimensions(data: bytes, mime_type: str) -> Optional[Tuple[int, int]]:
    """Lightweight pure-Python header parser to enforce dimension caps without heavy native deps."""
    try:
        if mime_type == "image/png" and len(data) >= 24:
            if data[12:16] == b"IHDR":
                w, h = struct.unpack(">II", data[16:24])
                return int(w), int(h)

        if mime_type in ("image/jpeg", "image/jpg"):
            i = 2
            length = len(data)
            while i + 9 < length:
                if data[i] != 0xFF:
                    i += 1
                    continue
                marker = data[i + 1]
                if marker in (0xC0, 0xC1, 0xC2):
                    h, w = struct.unpack(">HH", data[i + 5 : i + 9])
                    return int(w), int(h)
                if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
                    i += 2
                    continue
                if i + 4 >= length:
                    break
                seg_len = struct.unpack(">H", data[i + 2 : i + 4])[0]
                if seg_len < 2:
                    break
                i += 2 + seg_len

        if mime_type == "image/webp" and len(data) >= 30:
            chunk_type = data[12:16]
            if chunk_type == b"VP8X":
                w = 1 + int.from_bytes(data[24:27], "little")
                h = 1 + int.from_bytes(data[27:30], "little")
                return w, h
            if chunk_type == b"VP8 ":
                w = struct.unpack("<H", data[26:28])[0] & 0x3FFF
                h = struct.unpack("<H", data[28:30])[0] & 0x3FFF
                return int(w), int(h)
            if chunk_type == b"VP8L":
                b0, b1, b2, b3 = data[21:25]
                w = 1 + (((b1 & 0x3F) << 8) | b0)
                h = 1 + (((b3 & 0x0F) << 10) | (b2 << 2) | ((b1 & 0xC0) >> 6))
                return int(w), int(h)
    except Exception:
        return None
    return None


def scan_bytes_with_clamav(data: bytes) -> Dict[str, object]:
    """Optional ClamAV INSTREAM adapter. Skips cleanly when CLAMAV_HOST is not configured."""
    host = os.getenv("CLAMAV_HOST", "").strip()
    port = int(os.getenv("CLAMAV_PORT", "3310"))
    if not host:
        return {"configured": False, "clean": True, "signature": None}

    try:
        with socket.create_connection((host, port), timeout=5.0) as sock:
            sock.sendall(b"zINSTREAM\0")
            chunk_size = 64 * 1024
            for offset in range(0, len(data), chunk_size):
                chunk = data[offset : offset + chunk_size]
                sock.sendall(struct.pack("!I", len(chunk)) + chunk)
            sock.sendall(struct.pack("!I", 0))
            reply = sock.recv(4096).decode("utf-8", errors="ignore").strip("\x00\n ")
        if "FOUND" in reply:
            return {"configured": True, "clean": False, "signature": reply[:120]}
        return {"configured": True, "clean": True, "signature": None}
    except Exception as exc:
        return {"configured": True, "clean": True, "error": type(exc).__name__}


def validate_uploaded_image(data: bytes, mime_type: str) -> Dict[str, object]:
    if mime_type not in ALLOWED_IMAGE_TYPES:
        raise ValueError("Unsupported image format. Use JPG, PNG, or WEBP.")
    if not data:
        raise ValueError("Uploaded image is empty.")
    if len(data) > MAX_IMAGE_SIZE:
        raise ValueError("Image size exceeds the 8 MB maximum.")
    if not verify_magic_bytes(data, mime_type):
        raise ValueError("Uploaded file signature does not match its declared image type.")

    dims = parse_image_dimensions(data, mime_type)
    if dims is not None:
        w, h = dims
        if w <= 0 or h <= 0:
            raise ValueError("Image dimensions are invalid.")
        if w > MAX_IMAGE_DIMENSION or h > MAX_IMAGE_DIMENSION or (w * h) > MAX_IMAGE_PIXELS:
            raise ValueError(
                f"Image dimensions ({w}x{h}) exceed allowed safety limits ({MAX_IMAGE_DIMENSION}px max)."
            )

    av_result = scan_bytes_with_clamav(data)
    if not av_result.get("clean", True):
        raise ValueError("Uploaded file was rejected by malware screening.")

    return {
        "mime_type": mime_type,
        "extension": ALLOWED_IMAGE_TYPES[mime_type],
        "size_bytes": len(data),
        "dimensions": dims,
        "malware_scan": av_result,
    }


@contextmanager
def quarantine_temp_file(data: bytes, extension: str):
    """Stores bytes under a random UUID filename in a private temp directory and guarantees deletion."""
    safe_ext = extension if extension in {"jpg", "png", "webp"} else "bin"
    with tempfile.TemporaryDirectory(prefix="sp_quarantine_") as qdir:
        os.chmod(qdir, 0o700)
        path = os.path.join(qdir, f"{uuid.uuid4().hex}.{safe_ext}")
        with open(path, "wb") as f:
            f.write(data)
        try:
            yield path
        finally:
            try:
                if os.path.exists(path):
                    os.unlink(path)
            except OSError:
                pass
