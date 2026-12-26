"""Tests for safe upload handling (M2-2)."""

import io
import stat
import zipfile

import pytest

from app.api import uploads
from app.contracts.models import Language


def make_zip(entries: dict[str, bytes], *, compression: int = zipfile.ZIP_DEFLATED) -> io.BytesIO:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    buf.seek(0)
    return buf


def make_symlink_zip(link_name: str, target: str) -> io.BytesIO:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo(link_name)
        info.create_system = 3  # Unix
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, target)
    buf.seek(0)
    return buf


# --- read_snippet ---


def test_read_snippet_accepts_valid_code():
    result = uploads.read_snippet("print('hi')", Language.PYTHON, "hello.py")
    assert result.path == "hello.py"
    assert result.language is Language.PYTHON
    assert result.text == "print('hi')"


def test_read_snippet_rejects_oversized_code(monkeypatch):
    monkeypatch.setattr(uploads, "MAX_SNIPPET_BYTES", 10)
    with pytest.raises(uploads.UploadError, match="maximum size") as exc:
        uploads.read_snippet("x = 1234567890", Language.PYTHON, "a.py")
    assert exc.value.status_code == 413


def test_read_snippet_rejects_invalid_unicode():
    # JSON can hold half of a character pair, which cannot be stored as UTF-8.
    with pytest.raises(uploads.UploadError, match="valid UTF-8") as exc:
        uploads.read_snippet("x = '\ud800'", Language.PYTHON, "a.py")
    assert exc.value.status_code == 400

    with pytest.raises(uploads.UploadError, match="Filename"):
        uploads.read_snippet("x = 1", Language.PYTHON, "\ud800.py")


# --- read_file ---


def test_read_file_accepts_valid_source():
    result = uploads.read_file("folder/app.py", io.BytesIO(b"x = 1\n"), Language.PYTHON)
    assert result.path == "app.py"
    assert result.language is Language.PYTHON
    assert result.text == "x = 1\n"


@pytest.mark.parametrize(
    ("filename", "language"),
    [
        ("evil.exe", Language.PYTHON),
        ("notes.txt", Language.JAVASCRIPT),
        ("app.js", Language.PYTHON),
        ("script.py", Language.C),
        ("noextension", Language.PYTHON),
    ],
)
def test_read_file_rejects_disallowed_or_mismatched_extension(filename, language):
    with pytest.raises(uploads.UploadError, match="Unsupported file extension") as exc:
        uploads.read_file(filename, io.BytesIO(b"x = 1"), language)
    assert exc.value.status_code == 400


def test_read_file_rejects_oversized_upload(monkeypatch):
    monkeypatch.setattr(uploads, "MAX_FILE_BYTES", 16)
    with pytest.raises(uploads.UploadError, match="maximum size") as exc:
        uploads.read_file("big.py", io.BytesIO(b"a" * 32), Language.PYTHON)
    assert exc.value.status_code == 413


def test_read_file_rejects_binary_and_invalid_utf8():
    with pytest.raises(uploads.UploadError, match="binary"):
        uploads.read_file("bin.py", io.BytesIO(b"x = 1\x00\x01"), Language.PYTHON)

    with pytest.raises(uploads.UploadError, match="UTF-8"):
        uploads.read_file("bad.py", io.BytesIO(b"\xff\xfe"), Language.PYTHON)


def test_a_byte_order_mark_is_not_part_of_the_code():
    # Some Windows editors write this invisible mark at the start of a file.
    result = uploads.read_file("a.py", io.BytesIO(b"\xef\xbb\xbfx = 1"), Language.PYTHON)
    assert result.text == "x = 1"


def test_read_file_rejects_empty_filename():
    with pytest.raises(uploads.UploadError, match="Filename"):
        uploads.read_file("", io.BytesIO(b"x = 1"), Language.PYTHON)


# --- read_project ---


def test_read_project_reads_supported_languages_and_leaves_no_temp_files(tmp_path):
    archive = make_zip(
        {
            "src/app.py": b"print('hi')\n",
            "web/index.mjs": b"console.log(1);\n",
            "native/util.h": b"int add(int a, int b);\n",
            "README.md": b"# ignored doc\n",
        }
    )

    files = uploads.read_project(archive, temp_dir=tmp_path)

    assert [(f.path, f.language) for f in files] == [
        ("src/app.py", Language.PYTHON),
        ("web/index.mjs", Language.JAVASCRIPT),
        ("native/util.h", Language.C),
    ]
    assert list(tmp_path.iterdir()) == []


def test_read_project_rejects_invalid_zip_and_cleans_up(tmp_path):
    with pytest.raises(uploads.UploadError, match="not a valid .zip") as exc:
        uploads.read_project(io.BytesIO(b"not a zip file"), temp_dir=tmp_path)
    assert exc.value.status_code == 400
    assert list(tmp_path.iterdir()) == []


def test_read_project_rejects_oversized_zip_and_cleans_up(tmp_path, monkeypatch):
    monkeypatch.setattr(uploads, "MAX_ZIP_BYTES", 32)
    archive = make_zip({"a.py": b"x = 1\n" * 50})
    with pytest.raises(uploads.UploadError, match="maximum size") as exc:
        uploads.read_project(archive, temp_dir=tmp_path)
    assert exc.value.status_code == 413
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "bad_path",
    [
        "../outside.py",
        "sub/../../outside.py",
        "/etc/passwd.py",
        "\\windows\\evil.py",
        "C:/evil.py",
    ],
)
def test_read_project_rejects_zip_slip_and_cleans_up(tmp_path, bad_path):
    archive = make_zip({bad_path: b"x = 1\n"})
    with pytest.raises(uploads.UploadError, match="unsafe|traversal") as exc:
        uploads.read_project(archive, temp_dir=tmp_path)
    assert exc.value.status_code == 400
    assert list(tmp_path.iterdir()) == []


def test_read_project_rejects_symlink_in_zip_and_cleans_up(tmp_path):
    archive = make_symlink_zip("link.py", "/etc/passwd")
    with pytest.raises(uploads.UploadError, match="symbolic link") as exc:
        uploads.read_project(archive, temp_dir=tmp_path)
    assert exc.value.status_code == 400
    assert list(tmp_path.iterdir()) == []


def test_read_project_rejects_zip_bomb_by_uncompressed_size_and_cleans_up(tmp_path, monkeypatch):
    monkeypatch.setattr(uploads, "MAX_PROJECT_UNCOMPRESSED_BYTES", 1024)
    archive = make_zip({"bomb.py": b"a" * 4096})
    with pytest.raises(uploads.UploadError, match="uncompressed size") as exc:
        uploads.read_project(archive, temp_dir=tmp_path)
    assert exc.value.status_code == 413
    assert list(tmp_path.iterdir()) == []


def test_read_project_rejects_zip_bomb_by_compression_ratio_and_cleans_up(tmp_path, monkeypatch):
    monkeypatch.setattr(uploads, "MIN_RATIO_CHECK_BYTES", 1024)
    monkeypatch.setattr(uploads, "MAX_COMPRESSION_RATIO", 5)
    # Highly compressible repeated data triggers the compression-ratio guard.
    archive = make_zip({"bomb.py": b"0" * 50_000})
    with pytest.raises(uploads.UploadError, match="compression ratio") as exc:
        uploads.read_project(archive, temp_dir=tmp_path)
    assert exc.value.status_code == 413
    assert list(tmp_path.iterdir()) == []


def test_read_project_rejects_too_many_files_and_cleans_up(tmp_path, monkeypatch):
    monkeypatch.setattr(uploads, "MAX_PROJECT_FILES", 2)
    archive = make_zip({"a.py": b"x = 1", "b.py": b"x = 2", "c.py": b"x = 3"})
    with pytest.raises(uploads.UploadError, match="too many source files") as exc:
        uploads.read_project(archive, temp_dir=tmp_path)
    assert exc.value.status_code == 413
    assert list(tmp_path.iterdir()) == []


def test_read_project_rejects_too_many_zip_entries_and_cleans_up(tmp_path, monkeypatch):
    monkeypatch.setattr(uploads, "MAX_ZIP_ENTRIES", 2)
    archive = make_zip({"a.txt": b"1", "b.txt": b"2", "c.txt": b"3"})
    with pytest.raises(uploads.UploadError, match="too many entries") as exc:
        uploads.read_project(archive, temp_dir=tmp_path)
    assert exc.value.status_code == 413
    assert list(tmp_path.iterdir()) == []


def test_read_project_rejects_archive_with_no_supported_files_and_cleans_up(tmp_path):
    archive = make_zip({"notes.txt": b"hello", "data.json": b"{}"})
    with pytest.raises(uploads.UploadError, match="no supported source files") as exc:
        uploads.read_project(archive, temp_dir=tmp_path)
    assert exc.value.status_code == 400
    assert list(tmp_path.iterdir()) == []


# --- Zip files made on macOS ---

APPLE_DOUBLE = b"\x00\x05\x16\x07\x00\x02\x00\x00Mac OS X"


def test_read_project_skips_hidden_macos_files(tmp_path):
    archive = make_zip(
        {
            "shop/app.py": b"x = 1\n",
            "__MACOSX/shop/._app.py": APPLE_DOUBLE,
            "__MACOSX/._shop": APPLE_DOUBLE,
        }
    )
    files = uploads.read_project(archive, temp_dir=tmp_path)
    assert [file.path for file in files] == ["shop/app.py"]


def test_read_project_skips_only_the_hidden_macos_files(tmp_path):
    archive = make_zip({"__MACOSX/app.py": b"x = 1\n", "shop/._app.py": b"x = 2\n"})
    files = uploads.read_project(archive, temp_dir=tmp_path)
    assert [file.path for file in files] == ["__MACOSX/app.py", "shop/._app.py"]

    with pytest.raises(uploads.UploadError, match="binary"):
        uploads.read_project(make_zip({"shop/._app.py": APPLE_DOUBLE}), temp_dir=tmp_path)


def test_read_project_with_only_macos_files_has_no_source_files(tmp_path):
    archive = make_zip({"__MACOSX/._app.py": APPLE_DOUBLE})
    with pytest.raises(uploads.UploadError, match="no supported source files"):
        uploads.read_project(archive, temp_dir=tmp_path)


def test_hidden_macos_files_still_get_every_security_check(tmp_path, monkeypatch):
    with pytest.raises(uploads.UploadError, match="traversal"):
        uploads.read_project(make_zip({"__MACOSX/../../._a.py": b"x"}), temp_dir=tmp_path)
    with pytest.raises(uploads.UploadError, match="symbolic link"):
        uploads.read_project(make_symlink_zip("__MACOSX/._a.py", "/etc/passwd"), temp_dir=tmp_path)

    bomb = {"a.py": b"x = 1", "__MACOSX/._a.py": b"0" * 200_000}
    with pytest.raises(uploads.UploadError, match="compression ratio"):
        uploads.read_project(make_zip(bomb), temp_dir=tmp_path)
    monkeypatch.setattr(uploads, "MAX_PROJECT_UNCOMPRESSED_BYTES", 1024)
    with pytest.raises(uploads.UploadError, match="uncompressed size"):
        uploads.read_project(make_zip(bomb), temp_dir=tmp_path)
    monkeypatch.setattr(uploads, "MAX_ZIP_ENTRIES", 1)
    with pytest.raises(uploads.UploadError, match="too many entries"):
        uploads.read_project(make_zip(bomb), temp_dir=tmp_path)


# --- Zip files that cannot be opened ---


def change_zip(compression: int, change) -> io.BytesIO:
    data = bytearray(make_zip({"a.py": b"x = 1\n" * 100}, compression=compression).getvalue())
    change(data, data.index(b"PK\x03\x04"), data.index(b"PK\x01\x02"))
    return io.BytesIO(bytes(data))


def encrypt(data, local_header, central_header):
    data[local_header + 6] |= 1
    data[central_header + 8] |= 1


def use_unknown_compression(data, local_header, central_header):
    data[local_header + 8] = data[central_header + 10] = 99


def damage_content(data, local_header, central_header):
    start = data.index(b"a.py") + 4
    data[start : start + 4] = b"\xff" * 4


@pytest.mark.parametrize(
    ("compression", "change", "message"),
    [
        (zipfile.ZIP_DEFLATED, encrypt, "password"),
        (zipfile.ZIP_DEFLATED, use_unknown_compression, "damaged|compression"),
        (zipfile.ZIP_DEFLATED, damage_content, "damaged"),
        (zipfile.ZIP_STORED, damage_content, "damaged"),
    ],
)
def test_read_project_refuses_zip_files_that_cannot_be_opened(
    tmp_path, compression, change, message
):
    with pytest.raises(uploads.UploadError, match=message) as exc:
        uploads.read_project(change_zip(compression, change), temp_dir=tmp_path)
    assert exc.value.status_code == 400
    assert list(tmp_path.iterdir()) == []
