#!/usr/bin/env python3
"""File Protection Utility: password-based file encryption and restoration.

Setup:
    pip install cryptography

Usage:
    python file_protector.py protect notes.txt
    python file_protector.py restore notes.txt.protected -o notes_restored.txt

Original files are never deleted, and existing files are never overwritten.
"""

import argparse
import getpass
import os
import sys

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
except ImportError:
    sys.exit("Missing library. Install it with: pip install cryptography")

MAGIC = b"FPROT001"          # identifies the file format and version
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
HEADER_SIZE = len(MAGIC) + SALT_SIZE + NONCE_SIZE
MIN_PASSWORD_LENGTH = 12
MAX_FILE_SIZE = 100 * 1024 * 1024   # the whole file is held in memory
EXTENSION = ".protected"


class ProtectionError(Exception):
    """A problem that can be explained to the user."""


def derive_key(password: str, salt: bytes) -> bytes:
    """Turn a password into a 256-bit key. Deliberately slow to deter guessing."""
    kdf = Scrypt(salt=salt, length=32, n=2**17, r=8, p=1)
    return kdf.derive(password.encode("utf-8"))


def protect_data(data: bytes, password: str) -> bytes:
    salt = os.urandom(SALT_SIZE)      # new random values every time
    nonce = os.urandom(NONCE_SIZE)
    header = MAGIC + salt + nonce
    # The header is authenticated too, so changes to it are detected.
    encrypted = AESGCM(derive_key(password, salt)).encrypt(nonce, data, header)
    return header + encrypted


def restore_data(blob: bytes, password: str) -> bytes:
    if len(blob) < HEADER_SIZE + TAG_SIZE or not blob.startswith(MAGIC):
        raise ProtectionError("This is not a valid protected file.")
    header = blob[:HEADER_SIZE]
    salt = header[len(MAGIC):len(MAGIC) + SALT_SIZE]
    nonce = header[-NONCE_SIZE:]
    try:
        return AESGCM(derive_key(password, salt)).decrypt(
            nonce, blob[HEADER_SIZE:], header)
    except InvalidTag:
        raise ProtectionError(
            "Wrong password, or the file was changed or damaged.") from None


def read_file(path: str, limit: int) -> bytes:
    if not os.path.isfile(path):
        raise ProtectionError(f"File not found: {path}")
    with open(path, "rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ProtectionError("File is too large (maximum 100 MB).")
    return data


def write_new_file(path: str, data: bytes) -> None:
    """Create a file, refusing to overwrite. Remove it if writing fails."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        # 0o600: owner-only access on Linux and macOS.
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError:
        raise ProtectionError(
            f"'{path}' already exists. Choose another name with -o.") from None
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
    except BaseException:
        os.remove(path)
        raise


def ask_password(confirm: bool) -> str:
    password = getpass.getpass("Password: ")
    if confirm:
        if len(password) < MIN_PASSWORD_LENGTH:
            raise ProtectionError(
                f"Use at least {MIN_PASSWORD_LENGTH} characters.")
        if getpass.getpass("Confirm password: ") != password:
            raise ProtectionError("The passwords do not match.")
    elif not password:
        raise ProtectionError("Password cannot be empty.")
    return password


def main() -> int:
    parser = argparse.ArgumentParser(description="Protect or restore a file.")
    parser.add_argument("action", choices=["protect", "restore"])
    parser.add_argument("file", help="input file")
    parser.add_argument("-o", "--output", help="output file name")
    args = parser.parse_args()
    protecting = args.action == "protect"

    try:
        if args.output:
            output = args.output
        elif protecting:
            output = args.file + EXTENSION
        elif args.file.endswith(EXTENSION):
            output = args.file[:-len(EXTENSION)]
        else:
            raise ProtectionError("Give an output file name with -o.")

        # Check early, before asking for a password.
        if os.path.lexists(output):
            raise ProtectionError(
                f"'{output}' already exists. Choose another name with -o.")

        # A protected file is slightly larger than its original.
        limit = MAX_FILE_SIZE
        if not protecting:
            limit += HEADER_SIZE + TAG_SIZE
        data = read_file(args.file, limit)

        password = ask_password(confirm=protecting)
        operation = protect_data if protecting else restore_data
        write_new_file(output, operation(data, password))
    except (ProtectionError, OSError) as exc:
        print(f"Error: {exc}")
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.")
        return 1

    print(f"Success: created '{output}'.")
    if protecting:
        print("Keep your password safe: a forgotten password cannot be recovered.\n"
              "The original file is unchanged and still readable.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
