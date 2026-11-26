"""Content-addressable SHA-256 blob storage engine for PulseRegistry."""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
from pathlib import Path

SHA256_DIGEST_RE = re.compile(r"^sha256:([a-f0-9]{64})$")


class DigestFormatError(ValueError):
    """Raised when a digest string does not match 'sha256:<64 lowercase hex chars>'."""


class DigestMismatchError(ValueError):
    """Raised when computed SHA-256 digest does not match declared digest."""


class BlobNotFoundError(FileNotFoundError):
    """Raised when a requested blob digest is missing from content-addressable storage."""


def normalize_and_validate_digest(digest: str) -> str:
    """Validate and normalize a 'sha256:<hex>' digest string."""
    cleaned = (digest or "").strip().lower()
    if not SHA256_DIGEST_RE.match(cleaned):
        raise DigestFormatError(
            f"Invalid SHA-256 digest format '{digest}'. Expected 'sha256:<64 hex characters>'."
        )
    return cleaned


def compute_sha256_digest(data: bytes) -> str:
    """Return 'sha256:<hex>' for raw payload bytes."""
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


class BlobStore:
    """Content-addressable SHA-256 file store verifying digest integrity on upload and download."""

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = Path(root_dir).resolve()
        self.sha256_dir = self.root_dir / "sha256"
        self.sha256_dir.mkdir(parents=True, exist_ok=True)

    def _blob_path(self, digest: str) -> Path:
        normalized = normalize_and_validate_digest(digest)
        hex_part = normalized.split(":", 1)[1]
        prefix = hex_part[:2]
        return self.sha256_dir / prefix / hex_part

    def put_blob(self, data: bytes, expected_digest: str | None = None) -> tuple[str, int]:
        """Store bytes in CAS after verifying against expected_digest if provided.

        Returns (verified_digest, size_bytes).
        """
        actual_digest = compute_sha256_digest(data)
        if expected_digest is not None:
            normalized_expected = normalize_and_validate_digest(expected_digest)
            if actual_digest != normalized_expected:
                raise DigestMismatchError(
                    f"Digest mismatch: declared {normalized_expected}, computed {actual_digest}"
                )

        target_path = self._blob_path(actual_digest)
        target_path.parent.mkdir(parents=True, exist_ok=True)

        if not target_path.exists():
            fd, tmp_name = tempfile.mkstemp(dir=str(target_path.parent), prefix=".tmp_blob_")
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_name, target_path)
            finally:
                if os.path.exists(tmp_name):
                    try:
                        os.unlink(tmp_name)
                    except OSError:
                        pass

        return actual_digest, len(data)

    def get_blob(self, digest: str, verify_on_read: bool = True) -> bytes:
        """Read a blob from CAS and verify its SHA-256 digest on download."""
        normalized = normalize_and_validate_digest(digest)
        path = self._blob_path(normalized)
        if not path.exists():
            raise BlobNotFoundError(f"Blob not found for digest {normalized}")

        data = path.read_bytes()
        if verify_on_read:
            actual = compute_sha256_digest(data)
            if actual != normalized:
                raise DigestMismatchError(
                    f"Corrupted blob in storage: expected {normalized}, read {actual}"
                )
        return data

    def has_blob(self, digest: str) -> bool:
        """Check whether a blob exists and passes digest verification."""
        try:
            self.get_blob(digest, verify_on_read=True)
            return True
        except (DigestFormatError, BlobNotFoundError, DigestMismatchError):
            return False

    def total_storage_bytes(self) -> int:
        """Compute total bytes stored across all unique content-addressable blobs."""
        total = 0
        if not self.sha256_dir.exists():
            return 0
        for file_path in self.sha256_dir.rglob("*"):
            if file_path.is_file() and not file_path.name.startswith(".tmp_"):
                total += file_path.stat().st_size
        return total
