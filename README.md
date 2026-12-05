# PDF Password Remover (GTK 4)

A lightweight Python + GTK 4 desktop script to remove password protection from PDF files and save an unencrypted copy via a native save dialog.

Created by **Diogo Goivinho Godoi** with **Gemini AI**.

![PDF Password Remover main window](docs/screenshot.png)

## Features

- Native GTK 4 interface with file chooser, drag-and-drop support, and password visibility toggle
- Supports RC4-40, RC4-128, AES-128, and AES-256 encrypted PDFs (via `pypdf` + `cryptography`)
- Preserves pages, metadata, and bookmarks/outlines
- Handles owner-password-only restricted PDFs (leave password blank)
- Opens a native Save dialog pre-filled with `<original_name>_unlocked.pdf`
- Atomic file writes (safe even if overwriting the original PDF)
- Optionally pass an initial PDF file on the command line

## Requirements

- Python 3.10+
- GTK 4 & PyGObject (`python3-gobject` + `gtk4` on Fedora; `python3-gi` + `gir1.2-gtk-4.0` on Ubuntu/Debian)
- `pypdf` and `cryptography` (see `requirements.txt`)

## Setup

A local virtual environment inheriting system GTK 4 bindings is recommended:

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/pip install -r requirements.txt
```

## Usage

Run the GUI:

```bash
.venv/bin/python3 pdf_password_remover.py
```

Or pass a PDF file directly to pre-select it:

```bash
.venv/bin/python3 pdf_password_remover.py /path/to/protected.pdf
```

## Running Tests

```bash
.venv/bin/python3 -m unittest discover -s tests -v
```

## Troubleshooting

### `ModuleNotFoundError: No module named 'pypdf'` after a system Python upgrade

Because `.venv/bin/python3` symlinks to the system `python3`, upgrading your OS's Python minor version (for example, from Python 3.14 to 3.15) causes `.venv` to look for packages under the new version's `site-packages` directory instead of the old one. Recreate the virtual environment and reinstall dependencies to fix it:

```bash
rm -rf .venv
python3 -m venv --system-site-packages .venv
.venv/bin/pip install -r requirements.txt
```
