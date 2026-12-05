#!/usr/bin/env python3
"""GTK 4 desktop utility to remove password protection from PDF files."""

from __future__ import annotations

import importlib.metadata
import io
import os
import platform
import sys
import tempfile
import threading
from pathlib import Path
from typing import Optional

import pypdf
from pypdf import PasswordType, PdfReader, PdfWriter
from pypdf.errors import DependencyError, FileNotDecryptedError, PdfStreamError


class PdfUnlockError(Exception):
    """Base error for PDF password removal failures."""


class PdfNotEncryptedError(PdfUnlockError):
    """Raised when the selected PDF is not encrypted."""


class InvalidPasswordError(PdfUnlockError):
    """Raised when the provided password cannot decrypt the PDF."""


class PdfReadFailedError(PdfUnlockError):
    """Raised when the input PDF cannot be read or parsed."""


def default_unlocked_filename(input_path: Path) -> str:
    """Return a sensible default filename for the unlocked PDF."""
    return f"{input_path.stem}_unlocked.pdf"


def _package_version(package_name: str) -> Optional[str]:
    """Return installed distribution version for package_name, or None if unavailable."""
    try:
        return importlib.metadata.version(package_name)
    except importlib.metadata.PackageNotFoundError:
        return None


def get_third_party_credits(
    *, gtk_version: Optional[str] = None, pygobject_version: Optional[str] = None
) -> list[str]:
    """Build credit lines (with links) for Python and third-party libraries."""
    credits_list = [
        f"Python {platform.python_version()} https://www.python.org",
    ]
    if gtk_version:
        credits_list.append(f"GTK {gtk_version} https://www.gtk.org")
    if pygobject_version:
        credits_list.append(f"PyGObject {pygobject_version} https://pygobject.gnome.org")
    credits_list.append(f"pypdf {pypdf.__version__} https://pypdf.readthedocs.io")

    crypto_version = _package_version("cryptography")
    if crypto_version:
        credits_list.append(f"cryptography {crypto_version} https://cryptography.io")
    return credits_list


def unlock_pdf_bytes(input_path: Path, password: str) -> bytes:
    """Decrypt a password-protected PDF and return unencrypted PDF bytes.

    Args:
        input_path: Path to the encrypted PDF file.
        password: Password to unlock the PDF (may be empty for owner-only restrictions).

    Returns:
        Raw bytes of the decrypted PDF.

    Raises:
        PdfReadFailedError: If the file does not exist, cannot be read, or is not a valid PDF.
        PdfNotEncryptedError: If the PDF is not encrypted.
        InvalidPasswordError: If the password is incorrect.
    """
    if not input_path.is_file():
        raise PdfReadFailedError(f"File not found: {input_path}")

    try:
        reader = PdfReader(str(input_path))
    except (OSError, PdfStreamError, ValueError) as exc:
        raise PdfReadFailedError(f"Could not read PDF: {exc}") from exc

    if not reader.is_encrypted:
        raise PdfNotEncryptedError("This PDF is not password-protected.")

    try:
        decrypt_result = reader.decrypt(password)
    except DependencyError as exc:
        raise PdfReadFailedError(
            f"Missing cryptographic backend required to decrypt this PDF: {exc}"
        ) from exc
    except (PdfStreamError, ValueError, TypeError) as exc:
        raise PdfReadFailedError(f"Failed to decrypt PDF: {exc}") from exc

    if decrypt_result == PasswordType.NOT_DECRYPTED:
        raise InvalidPasswordError("Incorrect password. Please try again.")

    try:
        writer = PdfWriter(clone_from=reader)
        output_buffer = io.BytesIO()
        writer.write(output_buffer)
    except (FileNotDecryptedError, PdfStreamError, ValueError, OSError) as exc:
        raise PdfReadFailedError(f"Failed to generate unlocked PDF: {exc}") from exc

    return output_buffer.getvalue()


def write_bytes_atomically(output_path: Path, data: bytes) -> None:
    """Write bytes to output_path safely via a temp file in the target directory.

    Using a temporary file + os.replace ensures that even overwriting the
    original input PDF cannot leave a half-written or corrupted file.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=output_path.parent,
            prefix=f".{output_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(data)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, output_path)
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def unlock_pdf_file(input_path: Path, output_path: Path, password: str) -> None:
    """Unlock input_path with password and write the unencrypted PDF to output_path."""
    decrypted = unlock_pdf_bytes(input_path, password)
    write_bytes_atomically(output_path, decrypted)


def _create_pdf_filters() -> "Gio.ListStore":
    """Build file filters for PDF open/save dialogs."""
    from gi.repository import Gio, Gtk

    pdf_filter = Gtk.FileFilter()
    pdf_filter.set_name("PDF files (*.pdf)")
    pdf_filter.add_mime_type("application/pdf")
    pdf_filter.add_pattern("*.pdf")
    pdf_filter.add_pattern("*.PDF")

    all_filter = Gtk.FileFilter()
    all_filter.set_name("All files")
    all_filter.add_pattern("*")

    filters = Gio.ListStore.new(Gtk.FileFilter)
    filters.append(pdf_filter)
    filters.append(all_filter)
    return filters


def _build_gtk_app() -> "Gtk.Application":
    """Import GTK 4 and construct the desktop application."""
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Gdk", "4.0")
    from gi.repository import Gdk, Gio, GLib, Gtk

    css = """
    .status-error {
        color: #c01c28;
    }
    .status-success {
        color: #26a269;
    }
    .status-info {
        opacity: 0.8;
    }
    .disclaimer-box {
        background-color: rgba(229, 165, 10, 0.12);
        border: 1px solid rgba(229, 165, 10, 0.45);
        border-radius: 8px;
        padding: 8px 12px;
    }
    """

    class PdfPasswordRemoverWindow(Gtk.ApplicationWindow):
        def __init__(self, app: Gtk.Application) -> None:
            super().__init__(application=app, title="PDF Password Remover")
            self.set_default_size(520, 340)
            self.set_resizable(True)

            self._selected_file: Optional[Path] = None
            self._pending_pdf_bytes: Optional[bytes] = None
            self._busy = False
            self._closed = False
            self.connect("close-request", self._on_close_request)

            self._apply_css()
            self._build_ui()
            self._setup_drag_and_drop()

        def _on_close_request(self, _window: Gtk.Window) -> bool:
            self._closed = True
            self._pending_pdf_bytes = None
            return False

        def _apply_css(self) -> None:
            display = Gdk.Display.get_default()
            if display is None:
                return
            provider = Gtk.CssProvider()
            if hasattr(provider, "load_from_string"):
                provider.load_from_string(css)
            else:
                provider.load_from_data(css.encode("utf-8"))
            Gtk.StyleContext.add_provider_for_display(
                display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
            )

        def _build_ui(self) -> None:
            header = Gtk.HeaderBar()
            about_button = Gtk.Button.new_from_icon_name("help-about-symbolic")
            about_button.set_tooltip_text("About PDF Password Remover")
            about_button.connect("clicked", self._on_about_clicked)
            header.pack_end(about_button)
            self.set_titlebar(header)

            root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
            root.set_margin_top(20)
            root.set_margin_bottom(20)
            root.set_margin_start(20)
            root.set_margin_end(20)
            self.set_child(root)

            # Subtitle
            subtitle = Gtk.Label(
                label="Select a password-protected PDF, enter its password, and save an unencrypted copy.",
                xalign=0.0,
                wrap=True,
            )
            subtitle.add_css_class("dim-label")
            root.append(subtitle)

            # PDF file picker row
            file_section = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            file_label = Gtk.Label(label="PDF File", xalign=0.0)
            file_label.add_css_class("heading")
            file_section.append(file_label)

            file_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            self._file_entry = Gtk.Entry()
            self._file_entry.set_editable(False)
            self._file_entry.set_can_focus(False)
            self._file_entry.set_hexpand(True)
            self._file_entry.set_placeholder_text("No file selected (or drop a PDF here)")
            file_row.append(self._file_entry)

            self._choose_button = Gtk.Button(label="Choose PDF...")
            self._choose_button.connect("clicked", self._on_choose_file_clicked)
            file_row.append(self._choose_button)

            file_section.append(file_row)
            root.append(file_section)

            # Password input row
            password_section = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            password_label = Gtk.Label(label="Password", xalign=0.0)
            password_label.add_css_class("heading")
            password_section.append(password_label)

            self._password_entry = Gtk.PasswordEntry()
            self._password_entry.set_show_peek_icon(True)
            self._password_entry.set_property(
                "placeholder-text",
                "Enter PDF password (leave blank if only restricted)",
            )
            self._password_entry.connect("activate", self._on_unlock_clicked)
            password_section.append(self._password_entry)
            root.append(password_section)

            # Action row
            action_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            action_row.set_halign(Gtk.Align.END)

            self._spinner = Gtk.Spinner()
            self._spinner.set_visible(False)
            action_row.append(self._spinner)

            self._unlock_button = Gtk.Button(label="Unlock & Save...")
            self._unlock_button.add_css_class("suggested-action")
            self._unlock_button.set_sensitive(False)
            self._unlock_button.connect("clicked", self._on_unlock_clicked)
            action_row.append(self._unlock_button)

            root.append(action_row)

            # Status feedback label
            self._status_label = Gtk.Label(label="", xalign=0.0, wrap=True)
            self._status_label.set_selectable(True)
            root.append(self._status_label)

            # Free software / no warranty alert banner
            disclaimer_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            disclaimer_box.add_css_class("disclaimer-box")
            disclaimer_box.set_valign(Gtk.Align.END)
            disclaimer_box.set_vexpand(True)

            disclaimer_icon = Gtk.Image.new_from_icon_name("dialog-warning-symbolic")
            disclaimer_box.append(disclaimer_icon)

            disclaimer_label = Gtk.Label(
                label='Free software — provided "as is", without warranty of any kind.',
                xalign=0.0,
                wrap=True,
            )
            disclaimer_label.add_css_class("caption")
            disclaimer_label.set_hexpand(True)
            disclaimer_box.append(disclaimer_label)

            root.append(disclaimer_box)

        def _setup_drag_and_drop(self) -> None:
            drop_target = Gtk.DropTarget.new(Gio.File, Gdk.DragAction.COPY)
            drop_target.connect("drop", self._on_file_dropped)
            self.add_controller(drop_target)

        def _on_file_dropped(
            self, _target: Gtk.DropTarget, value: object, _x: float, _y: float
        ) -> bool:
            if self._busy or not isinstance(value, Gio.File):
                return False
            path_str = value.get_path()
            if not path_str:
                return False
            self.set_selected_file(Path(path_str))
            return True

        def set_selected_file(self, path: Path) -> None:
            self._selected_file = path
            self._file_entry.set_text(str(path))
            self._file_entry.set_tooltip_text(str(path))
            self._unlock_button.set_sensitive(not self._busy)
            self._set_status(f"Selected: {path.name}", style="status-info")
            self._password_entry.grab_focus()

        def _set_busy(self, busy: bool) -> None:
            self._busy = busy
            self._choose_button.set_sensitive(not busy)
            self._password_entry.set_sensitive(not busy)
            self._unlock_button.set_sensitive(
                (not busy) and (self._selected_file is not None)
            )
            self._spinner.set_visible(busy)
            if busy:
                self._spinner.start()
            else:
                self._spinner.stop()

        def _set_status(self, message: str, style: str = "status-info") -> None:
            for css_class in ("status-error", "status-success", "status-info"):
                self._status_label.remove_css_class(css_class)
            if message:
                self._status_label.add_css_class(style)
            self._status_label.set_text(message)

        def _on_choose_file_clicked(self, _button: Gtk.Button) -> None:
            dialog = Gtk.FileDialog(title="Select Protected PDF")
            filters = _create_pdf_filters()
            dialog.set_filters(filters)
            dialog.set_default_filter(filters.get_item(0))

            if self._selected_file is not None and self._selected_file.parent.is_dir():
                dialog.set_initial_folder(
                    Gio.File.new_for_path(str(self._selected_file.parent))
                )

            dialog.open(self, None, self._on_open_dialog_finish)

        def _on_open_dialog_finish(
            self, dialog: Gtk.FileDialog, result: Gio.AsyncResult
        ) -> None:
            try:
                gfile = dialog.open_finish(result)
            except GLib.Error as err:
                if err.matches(Gtk.DialogError.quark(), Gtk.DialogError.DISMISSED):
                    return
                self._set_status(f"Could not open file dialog: {err.message}", "status-error")
                return

            if gfile is None:
                return
            path_str = gfile.get_path()
            if path_str:
                self.set_selected_file(Path(path_str))

        def _on_unlock_clicked(self, _widget: Gtk.Widget) -> None:
            if self._busy or self._selected_file is None:
                return

            input_path = self._selected_file
            password = self._password_entry.get_text()

            self._set_busy(True)
            self._set_status("Unlocking PDF...", "status-info")

            worker = threading.Thread(
                target=self._decrypt_worker,
                args=(input_path, password),
                daemon=True,
            )
            worker.start()

        def _decrypt_worker(self, input_path: Path, password: str) -> None:
            try:
                unlocked_bytes = unlock_pdf_bytes(input_path, password)
            except PdfUnlockError as exc:
                GLib.idle_add(self._on_decrypt_error, exc)
            except Exception as exc:
                GLib.idle_add(
                    self._on_decrypt_error,
                    PdfReadFailedError(f"Unexpected error: {exc}"),
                )
            else:
                GLib.idle_add(self._on_decrypt_success, input_path, unlocked_bytes)

        def _on_decrypt_error(self, error: PdfUnlockError) -> bool:
            if self._closed:
                return False
            self._set_busy(False)
            self._set_status(str(error), "status-error")
            if isinstance(error, InvalidPasswordError):
                self._password_entry.grab_focus()
                self._password_entry.select_region(0, -1)
            return False

        def _on_decrypt_success(self, input_path: Path, unlocked_bytes: bytes) -> bool:
            if self._closed:
                return False
            self._pending_pdf_bytes = unlocked_bytes
            self._set_status("PDF unlocked. Choose where to save...", "status-info")

            dialog = Gtk.FileDialog(title="Save Unencrypted PDF")
            filters = _create_pdf_filters()
            dialog.set_filters(filters)
            dialog.set_default_filter(filters.get_item(0))
            dialog.set_initial_name(default_unlocked_filename(input_path))
            if input_path.parent.is_dir():
                dialog.set_initial_folder(Gio.File.new_for_path(str(input_path.parent)))

            dialog.save(self, None, self._on_save_dialog_finish)
            return False

        def _on_save_dialog_finish(
            self, dialog: Gtk.FileDialog, result: Gio.AsyncResult
        ) -> None:
            data = self._pending_pdf_bytes
            self._pending_pdf_bytes = None

            try:
                gfile = dialog.save_finish(result)
            except GLib.Error as err:
                self._set_busy(False)
                if err.matches(Gtk.DialogError.quark(), Gtk.DialogError.DISMISSED):
                    self._set_status("Save cancelled.", "status-info")
                else:
                    self._set_status(
                        f"Could not open save dialog: {err.message}", "status-error"
                    )
                return

            if gfile is None or data is None:
                self._set_busy(False)
                return

            path_str = gfile.get_path()
            if not path_str:
                self._set_busy(False)
                self._set_status(
                    "Selected destination is not a local file path.", "status-error"
                )
                return

            output_path = Path(path_str)
            try:
                write_bytes_atomically(output_path, data)
            except OSError as exc:
                self._set_busy(False)
                self._set_status(f"Failed to save file: {exc}", "status-error")
                return

            self._password_entry.set_text("")
            self._set_busy(False)
            self._set_status(
                f"Saved unencrypted PDF to: {output_path}", "status-success"
            )

        def _insert_about_link(
            self,
            dialog: Gtk.AboutDialog,
            anchor_url: str,
            label: str,
            url: str,
        ) -> None:
            def find_anchor(widget: Gtk.Widget) -> Optional[Gtk.Label]:
                if isinstance(widget, Gtk.Label) and anchor_url in (
                    widget.get_label() or ""
                ):
                    return widget
                child = widget.get_first_child()
                while child is not None:
                    found = find_anchor(child)
                    if found is not None:
                        return found
                    child = child.get_next_sibling()
                return None

            anchor = find_anchor(dialog)
            if anchor is None:
                return
            parent = anchor.get_parent()
            if not isinstance(parent, Gtk.Box):
                return

            link_label = Gtk.Label(use_markup=True)
            link_label.set_markup(
                f'<a href="{GLib.markup_escape_text(url)}">'
                f"{GLib.markup_escape_text(label)}</a>"
            )
            link_label.set_halign(anchor.get_halign())
            link_label.set_justify(anchor.get_justify())
            parent.insert_child_after(link_label, anchor)

        def _on_about_clicked(self, _button: Gtk.Button) -> None:
            dialog = Gtk.AboutDialog(
                transient_for=self,
                modal=True,
                program_name="PDF Password Remover",
                comments=(
                    "Remove password protection from PDF files and save an unencrypted copy.\n"
                    "Author: Diogo Goivinho Godoi\n"
                    "Created with Gemini AI\n\n"
                    'Free software — provided "as is", without warranty of any kind.'
                ),
                logo_icon_name="application-pdf",
                authors=[
                    "Diogo Goivinho Godoi",
                    "LinkedIn https://www.linkedin.com/in/dggodoi/",
                    "YouTube Channel https://www.youtube.com/@dggodoi",
                ],
                website="https://www.linkedin.com/in/dggodoi/",
                website_label="LinkedIn",
                license=(
                    'This is free software provided "as is", without warranty of any kind, '
                    "express or implied, including but not limited to the warranties of "
                    "merchantability, fitness for a particular purpose, and noninfringement. "
                    "In no event shall the author be liable for any claim, damages, or other "
                    "liability arising from the use of this software."
                ),
                wrap_license=True,
            )
            self._insert_about_link(
                dialog,
                anchor_url="https://www.linkedin.com/in/dggodoi/",
                label="YouTube Channel",
                url="https://www.youtube.com/@dggodoi",
            )
            gtk_ver = (
                f"{Gtk.get_major_version()}"
                f".{Gtk.get_minor_version()}"
                f".{Gtk.get_micro_version()}"
            )
            dialog.add_credit_section(
                "AI Assistance",
                ["Gemini AI https://gemini.google.com"],
            )
            dialog.add_credit_section(
                "Third-Party Software",
                get_third_party_credits(
                    gtk_version=gtk_ver,
                    pygobject_version=getattr(gi, "__version__", None),
                ),
            )
            dialog.present()

    class PdfPasswordRemoverApp(Gtk.Application):
        def __init__(self) -> None:
            super().__init__(
                application_id="com.local.PdfPasswordRemover",
                flags=Gio.ApplicationFlags.HANDLES_OPEN,
            )

        def _ensure_window(self) -> PdfPasswordRemoverWindow:
            window = self.get_active_window()
            if not isinstance(window, PdfPasswordRemoverWindow):
                window = PdfPasswordRemoverWindow(self)
            window.present()
            return window

        def do_activate(self) -> None:
            self._ensure_window()

        def do_open(self, files: list[Gio.File], _n_files: int, _hint: str) -> None:
            window = self._ensure_window()
            if files:
                path_str = files[0].get_path()
                if path_str:
                    window.set_selected_file(Path(path_str))

    return PdfPasswordRemoverApp()


def main(argv: Optional[list[str]] = None) -> int:
    """Launch the GTK 4 PDF Password Remover GUI."""
    args = sys.argv if argv is None else argv
    try:
        app = _build_gtk_app()
    except (ImportError, ValueError) as exc:
        print(
            f"Error: GTK 4 / PyGObject is required to run the GUI ({exc}).\n"
            "On Fedora: sudo dnf install python3-gobject gtk4\n"
            "On Ubuntu/Debian: sudo apt install python3-gi gir1.2-gtk-4.0",
            file=sys.stderr,
        )
        return 1
    return app.run(args)


if __name__ == "__main__":
    raise SystemExit(main())
