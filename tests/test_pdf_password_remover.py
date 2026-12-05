"""Tests for pdf_password_remover PDF unlocking and file writing."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pypdf import PdfReader, PdfWriter

from pdf_password_remover import (
    InvalidPasswordError,
    PdfNotEncryptedError,
    PdfReadFailedError,
    default_unlocked_filename,
    get_third_party_credits,
    unlock_pdf_bytes,
    unlock_pdf_file,
)


def _create_sample_pdf(
    path: Path,
    *,
    pages: int = 2,
    user_password: str | None = None,
    owner_password: str | None = None,
    algorithm: str = "AES-256",
    title: str = "Sample Document",
) -> None:
    writer = PdfWriter()
    for index in range(pages):
        writer.add_blank_page(width=200, height=300)
        writer.add_outline_item(title=f"Page {index + 1}", page_number=index)
    writer.add_metadata({"/Title": title, "/Author": "Unit Test"})
    if user_password is not None or owner_password is not None:
        writer.encrypt(
            user_password=user_password or "",
            owner_password=owner_password,
            algorithm=algorithm,
        )
    with path.open("wb") as fh:
        writer.write(fh)


class TestPdfPasswordRemover(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_unlock_all_encryption_algorithms(self) -> None:
        for algo in ("RC4-40", "RC4-128", "AES-128", "AES-256"):
            with self.subTest(algorithm=algo):
                src = self.tmp_dir / f"locked_{algo}.pdf"
                dst = self.tmp_dir / f"unlocked_{algo}.pdf"
                _create_sample_pdf(
                    src,
                    pages=3,
                    user_password="s3cret!",
                    owner_password="owner_pw",
                    algorithm=algo,
                    title=f"Title {algo}",
                )

                unlock_pdf_file(src, dst, "s3cret!")

                reader = PdfReader(str(dst))
                self.assertFalse(reader.is_encrypted)
                self.assertNotIn("/Encrypt", reader.trailer)
                self.assertEqual(len(reader.pages), 3)
                self.assertIsNotNone(reader.metadata)
                self.assertEqual(reader.metadata.title, f"Title {algo}")
                self.assertEqual(len(reader.outline), 3)

    def test_unlock_owner_restricted_pdf_with_empty_password(self) -> None:
        src = self.tmp_dir / "restricted.pdf"
        dst = self.tmp_dir / "unrestricted.pdf"
        _create_sample_pdf(src, user_password="", owner_password="owner-only")

        unlock_pdf_file(src, dst, "")

        reader = PdfReader(str(dst))
        self.assertFalse(reader.is_encrypted)
        self.assertEqual(len(reader.pages), 2)

    def test_wrong_password_raises_invalid_password_error(self) -> None:
        src = self.tmp_dir / "locked.pdf"
        _create_sample_pdf(src, user_password="correct")

        with self.assertRaises(InvalidPasswordError):
            unlock_pdf_bytes(src, "wrong")

    def test_unencrypted_pdf_raises_not_encrypted_error(self) -> None:
        src = self.tmp_dir / "plain.pdf"
        _create_sample_pdf(src)

        with self.assertRaises(PdfNotEncryptedError):
            unlock_pdf_bytes(src, "anything")

    def test_missing_file_raises_read_failed_error(self) -> None:
        with self.assertRaises(PdfReadFailedError):
            unlock_pdf_bytes(self.tmp_dir / "does_not_exist.pdf", "pw")

    def test_invalid_pdf_raises_read_failed_error(self) -> None:
        bad = self.tmp_dir / "not_a_pdf.pdf"
        bad.write_text("hello world", encoding="utf-8")

        with self.assertRaises(PdfReadFailedError):
            unlock_pdf_bytes(bad, "pw")

    def test_in_place_overwrite_is_safe(self) -> None:
        pdf_path = self.tmp_dir / "inplace.pdf"
        _create_sample_pdf(pdf_path, pages=2, user_password="pass")

        unlock_pdf_file(pdf_path, pdf_path, "pass")

        reader = PdfReader(str(pdf_path))
        self.assertFalse(reader.is_encrypted)
        self.assertEqual(len(reader.pages), 2)

    def test_default_unlocked_filename(self) -> None:
        self.assertEqual(
            default_unlocked_filename(Path("/tmp/bank_statement.pdf")),
            "bank_statement_unlocked.pdf",
        )

    def test_third_party_credits_include_core_stack(self) -> None:
        credits_list = get_third_party_credits(
            gtk_version="4.24.2", pygobject_version="3.52.0"
        )
        joined = "\n".join(credits_list)
        self.assertIn("Python ", joined)
        self.assertIn("GTK 4.24.2", joined)
        self.assertIn("PyGObject 3.52.0", joined)
        self.assertIn("pypdf ", joined)
        self.assertIn("cryptography ", joined)


if __name__ == "__main__":
    unittest.main()
