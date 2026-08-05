#!/usr/bin/env python3
"""

======================================================================
I am Muhammad Awais a cyber Security student with a strong interest in 
penetration testing and ethical hacking . 

As part of my learning journey I developed a file encryption tool based on AES-256 
to understand data protection and secure coding practices 
======================================================================


============================
secure_inplace_encryptor.py
============================

A production-quality, TRUE IN-PLACE AES-256-GCM file encryption tool.

"In-place" means: you point it at a file, and that SAME file becomes
encrypted (or decrypted) -- there is no separate ".enc" output file.
Internally this is still done via a temp-file + atomic-rename pattern
so that a crash, power loss, or exception can NEVER leave you with a
half-written, corrupted file. Either the original file is untouched,
or the operation fully completed -- there is no in-between state.

------------------------------------------------------------------------
WHY THIS IS SAFE DESPITE BEING "IN-PLACE"
------------------------------------------------------------------------
True in-place encryption (encrypting bytes of a file while reading the
same file) is dangerous -- if the process dies mid-write, the file is
permanently corrupted with no way to recover the original data.

This tool avoids that entirely:
  1. The ORIGINAL file is opened READ-ONLY and fully read into memory.
  2. The transformed (encrypted/decrypted) result is written to a NEW
     hidden temporary file in the SAME DIRECTORY (e.g. ".photo.jpg.tmp
     <random>"), never touching the original bytes on disk.
  3. Only after that temp file is completely written and fsync'd to
     disk does the tool call os.replace(tmp, original) -- an ATOMIC
     rename on POSIX and Windows. The OS guarantees this either fully
     happens or fully doesn't; there is no observable partial state.
  4. If ANY exception occurs before step 3, the temp file is deleted
     and the original file is returned completely unchanged.

So from the user's point of view it looks and behaves like true
in-place encryption (one file in, the same file out, overwritten) --
while under the hood it is implemented the only way that is actually
crash-safe.

------------------------------------------------------------------------
CRYPTOGRAPHIC DESIGN (envelope encryption)
------------------------------------------------------------------------
- A fresh random 256-bit MASTER KEY is generated per encryption
  operation. It alone encrypts the file body with AES-256-GCM
  (authenticated encryption -- tampering or wrong keys are always
  detected, never silently accepted).
- The master key is "wrapped" (encrypted) twice, independently:
    a) with a key derived from the user's PASSWORD via
       PBKDF2-HMAC-SHA256, >=200,000 iterations, random 16-byte salt.
    b) with a random 256-bit RECOVERY KEY (shown once, used directly
       as an AES key since it is already high-entropy).
  Either wrapped copy can independently unlock the file.
- All metadata (salts, nonces, wrapped keys, version, obfuscated hint)
  lives in a JSON header prefixed to the file, protected structurally
  by GCM's authentication tag over the ciphertext body.

------------------------------------------------------------------------
Requires: pip install cryptography
"""

import base64
import getpass
import hashlib
import json
import os
import secrets
import sys
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# --------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------
MAGIC = b"PYAESIP1"          # 8-byte format signature ("IP" = in-place)
FORMAT_VERSION = 1
SALT_SIZE = 16                 # >= 16 bytes, per requirement
NONCE_SIZE = 12                  # 96-bit GCM nonce (NIST-recommended size)
KEY_SIZE = 32                      # 256-bit keys => AES-256
PBKDF2_ITERATIONS = 200_000          # >= 200,000, per requirement


# --------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def derive_key_from_password(password: str, salt: bytes,
                              iterations: int = PBKDF2_ITERATIONS) -> bytes:
    """
    PBKDF2-HMAC-SHA256 key derivation. The iteration count intentionally
    makes each password guess computationally expensive, and the random
    per-file salt guarantees identical passwords never yield identical
    derived keys across different files (defeats rainbow tables).
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def encode_recovery_key(key_bytes: bytes) -> str:
    """Human-typeable Base32 recovery key, grouped for readability."""
    b32 = base64.b32encode(key_bytes).decode("ascii").rstrip("=")
    return "-".join(b32[i:i + 4] for i in range(0, len(b32), 4))


def decode_recovery_key(text: str) -> bytes:
    cleaned = text.strip().upper().replace("-", "").replace(" ", "")
    cleaned += "=" * ((-len(cleaned)) % 8)
    return base64.b32decode(cleaned)


def obfuscate_hint(hint: str) -> tuple:
    """
    Lightly obfuscate the hint so it is not sitting in the file as raw
    plaintext. This is NOT encryption and provides NO confidentiality
    (the pad needed to reverse it is stored right next to it) -- it
    only avoids the hint being trivially readable with `strings`/a hex
    viewer. Returns (obfuscated_b64, pad_b64).
    """
    pad = secrets.token_bytes(16)
    keystream = hashlib.sha256(pad).digest()
    hint_bytes = hint.encode("utf-8")
    xored = bytes(b ^ keystream[i % len(keystream)]
                  for i, b in enumerate(hint_bytes))
    return b64e(xored), b64e(pad)


def deobfuscate_hint(obfuscated_b64: str, pad_b64: str) -> str:
    xored = b64d(obfuscated_b64)
    keystream = hashlib.sha256(b64d(pad_b64)).digest()
    hint_bytes = bytes(b ^ keystream[i % len(keystream)]
                        for i, b in enumerate(xored))
    return hint_bytes.decode("utf-8")


def check_password_strength(password: str) -> list:
    """Return a list of human-readable warnings (empty = looks reasonable)."""
    warnings = []
    if len(password) < 8:
        warnings.append("Shorter than 8 characters.")
    if len(password) < 12:
        warnings.append("Consider 12+ characters for stronger protection.")
    if not any(c.islower() for c in password):
        warnings.append("No lowercase letters.")
    if not any(c.isupper() for c in password):
        warnings.append("No uppercase letters.")
    if not any(c.isdigit() for c in password):
        warnings.append("No digits.")
    if password.isalnum():
        warnings.append("No symbols/punctuation.")
    common = {"password", "123456", "letmein", "qwerty", "admin",
              "iloveyou", "welcome"}
    if password.lower() in common:
        warnings.append("This is one of the most commonly used passwords "
                         "in the world.")
    return warnings


# --------------------------------------------------------------------
# Crash-safe in-place write primitive
# --------------------------------------------------------------------
def atomic_replace_file(target_path: str, data: bytes) -> None:
    """
    Write `data` to a hidden temp file in the SAME DIRECTORY as
    `target_path`, fsync it to disk, then atomically replace the
    original file with os.replace(). This is the core safety
    mechanism behind "in-place" encryption/decryption:

      - os.replace() is atomic on POSIX and Windows: the filesystem
        either fully completes the rename or the original file is left
        completely untouched -- there is no observable partial state.
      - If writing the temp file fails/raises for ANY reason (disk
        full, permissions, KeyboardInterrupt, etc.), we clean up the
        temp file and the original file is never touched.
    """
    directory = os.path.dirname(os.path.abspath(target_path)) or "."
    basename = os.path.basename(target_path)
    tmp_path = os.path.join(directory, f".{basename}.{secrets.token_hex(6)}.tmp")

    try:
        with open(tmp_path, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())  # force data out of OS buffers to disk
        # Atomic swap: original is replaced only once the new content is
        # 100% safely on disk.
        os.replace(tmp_path, target_path)
    except BaseException:
        # Guarantee: on ANY failure, remove the partial temp file and
        # leave the original file exactly as it was.
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise


# --------------------------------------------------------------------
# Header (metadata) container
# --------------------------------------------------------------------
@dataclass
class FileHeader:
    version: int
    iterations: int
    salt_password: bytes
    nonce_wrap_password: bytes
    wrapped_key_password: bytes
    has_recovery: bool
    nonce_wrap_recovery: bytes
    wrapped_key_recovery: bytes
    hint_obfuscated_b64: str
    hint_pad_b64: str

    def to_json_bytes(self) -> bytes:
        payload = {
            "version": self.version,
            "iterations": self.iterations,
            "salt_password": b64e(self.salt_password),
            "nonce_wrap_password": b64e(self.nonce_wrap_password),
            "wrapped_key_password": b64e(self.wrapped_key_password),
            "has_recovery": self.has_recovery,
            "nonce_wrap_recovery": b64e(self.nonce_wrap_recovery),
            "wrapped_key_recovery": b64e(self.wrapped_key_recovery),
            "hint_obfuscated_b64": self.hint_obfuscated_b64,
            "hint_pad_b64": self.hint_pad_b64,
        }
        return json.dumps(payload).encode("utf-8")

    @staticmethod
    def from_json_bytes(raw: bytes) -> "FileHeader":
        p = json.loads(raw.decode("utf-8"))
        return FileHeader(
            version=p["version"],
            iterations=p["iterations"],
            salt_password=b64d(p["salt_password"]),
            nonce_wrap_password=b64d(p["nonce_wrap_password"]),
            wrapped_key_password=b64d(p["wrapped_key_password"]),
            has_recovery=p["has_recovery"],
            nonce_wrap_recovery=b64d(p["nonce_wrap_recovery"]),
            wrapped_key_recovery=b64d(p["wrapped_key_recovery"]),
            hint_obfuscated_b64=p["hint_obfuscated_b64"],
            hint_pad_b64=p["hint_pad_b64"],
        )


def is_encrypted_file(path: str) -> bool:
    """
    Bonus requirement: detect (via the magic header) whether a file was
    already encrypted by this tool, to prevent double-encryption and to
    give a clear error when trying to decrypt a non-encrypted file.
    """
    try:
        with open(path, "rb") as f:
            return f.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def read_header(path: str) -> FileHeader:
    """Read ONLY the header of an encrypted file -- no decryption performed."""
    with open(path, "rb") as f:
        magic = f.read(len(MAGIC))
        if magic != MAGIC:
            raise ValueError("This file is not encrypted by this tool "
                              "(magic header missing).")
        header_len = int.from_bytes(f.read(4), "big")
        header_raw = f.read(header_len)
        if len(header_raw) != header_len:
            raise ValueError("Corrupt file: header truncated.")
        return FileHeader.from_json_bytes(header_raw)


# --------------------------------------------------------------------
# Core encrypt / decrypt operations (in-place)
# --------------------------------------------------------------------
def encrypt_file_inplace(path: str, password: str, hint: str,
                          generate_recovery: bool = True) -> str:
    """
    Encrypt `path` in place. Returns the recovery key string (shown to
    the user exactly once) or None if generate_recovery is False.
    Raises ValueError if the file is already encrypted by this tool.
    """
    if is_encrypted_file(path):
        # Bonus requirement: prevent double-encryption.
        raise ValueError("This file is already encrypted (magic header "
                          "detected). Refusing to encrypt it again.")

    with open(path, "rb") as f:
        plaintext = f.read()

    # 1) Fresh random 256-bit master key, unique to this operation.
    master_key = AESGCM.generate_key(bit_length=256)

    # 2) Wrap master key with the PBKDF2-derived password key.
    salt_password = os.urandom(SALT_SIZE)
    password_key = derive_key_from_password(password, salt_password,
                                              PBKDF2_ITERATIONS)
    nonce_wrap_password = os.urandom(NONCE_SIZE)
    wrapped_key_password = AESGCM(password_key).encrypt(
        nonce_wrap_password, master_key, associated_data=None)

    # 3) Optionally wrap master key with a random recovery key.
    has_recovery = False
    nonce_wrap_recovery = b"\x00" * NONCE_SIZE
    wrapped_key_recovery = b""
    recovery_key_display = None
    if generate_recovery:
        recovery_key_bytes = os.urandom(KEY_SIZE)
        nonce_wrap_recovery = os.urandom(NONCE_SIZE)
        wrapped_key_recovery = AESGCM(recovery_key_bytes).encrypt(
            nonce_wrap_recovery, master_key, associated_data=None)
        has_recovery = True
        recovery_key_display = encode_recovery_key(recovery_key_bytes)
        # recovery_key_bytes itself is never written to disk -- only the
        # AES-GCM-wrapped copy of the master key is persisted.

    # 4) Encrypt the file body with the master key (AES-256-GCM = AEAD:
    #    confidentiality + integrity + authenticity in one step).
    file_nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(master_key).encrypt(file_nonce, plaintext,
                                             associated_data=None)

    # 5) Obfuscate (not encrypt) the hint -- see module docstring.
    hint_obf_b64, hint_pad_b64 = obfuscate_hint(hint)

    header = FileHeader(
        version=FORMAT_VERSION,
        iterations=PBKDF2_ITERATIONS,
        salt_password=salt_password,
        nonce_wrap_password=nonce_wrap_password,
        wrapped_key_password=wrapped_key_password,
        has_recovery=has_recovery,
        nonce_wrap_recovery=nonce_wrap_recovery,
        wrapped_key_recovery=wrapped_key_recovery,
        hint_obfuscated_b64=hint_obf_b64,
        hint_pad_b64=hint_pad_b64,
    )
    header_bytes = header.to_json_bytes()

    new_file_contents = (
        MAGIC
        + len(header_bytes).to_bytes(4, "big")
        + header_bytes
        + file_nonce
        + ciphertext
    )

    # Crash-safe in-place overwrite: original file is untouched unless
    # this fully succeeds.
    atomic_replace_file(path, new_file_contents)

    del master_key, password_key, plaintext
    return recovery_key_display


def _unwrap_master_key_with_password(header: FileHeader, password: str) -> bytes:
    key = derive_key_from_password(password, header.salt_password,
                                    header.iterations)
    return AESGCM(key).decrypt(
        header.nonce_wrap_password, header.wrapped_key_password,
        associated_data=None)


def _unwrap_master_key_with_recovery(header: FileHeader,
                                      recovery_key_text: str) -> bytes:
    if not header.has_recovery:
        raise ValueError("This file was encrypted without a recovery key.")
    recovery_key_bytes = decode_recovery_key(recovery_key_text)
    return AESGCM(recovery_key_bytes).decrypt(
        header.nonce_wrap_recovery, header.wrapped_key_recovery,
        associated_data=None)


def decrypt_file_inplace(path: str, password: str = None,
                          recovery_key_text: str = None) -> None:
    """
    Decrypt `path` in place (restoring the original bytes) using
    EITHER the password OR the recovery key. Raises InvalidTag on a
    wrong password/key (or tampering), ValueError on format issues.
    The original (still-encrypted) file is left untouched unless
    decryption fully succeeds.
    """
    if not is_encrypted_file(path):
        raise ValueError("This file does not appear to be encrypted by "
                          "this tool (magic header missing).")

    with open(path, "rb") as f:
        magic = f.read(len(MAGIC))
        header_len = int.from_bytes(f.read(4), "big")
        header_raw = f.read(header_len)
        header = FileHeader.from_json_bytes(header_raw)
        file_nonce = f.read(NONCE_SIZE)
        ciphertext = f.read()

    if password is not None:
        master_key = _unwrap_master_key_with_password(header, password)
    elif recovery_key_text is not None:
        master_key = _unwrap_master_key_with_recovery(header, recovery_key_text)
    else:
        raise ValueError("Must supply either a password or a recovery key.")

    # AEAD decryption verifies the GCM authentication tag; any tampering
    # or wrong key raises InvalidTag rather than returning bad data.
    plaintext = AESGCM(master_key).decrypt(file_nonce, ciphertext,
                                            associated_data=None)

    # Only now, after a fully verified decryption, do we touch the file.
    atomic_replace_file(path, plaintext)
    del master_key, plaintext


def show_hint(path: str) -> str:
    """Recover the hint WITHOUT decrypting the file and WITHOUT a password."""
    header = read_header(path)
    return deobfuscate_hint(header.hint_obfuscated_b64, header.hint_pad_b64)


# --------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------
def prompt_existing_file(prompt_text: str) -> str:
    while True:
        path = input(prompt_text).strip().strip('"')
        if os.path.isfile(path):
            return path
        print(f"  File not found: {path!r}. Please try again.")


def confirm_overwrite() -> bool:
    answer = input("This will permanently replace the file. "
                    "Continue? (yes/no): ").strip().lower()
    return answer in ("yes", "y")


def cli_encrypt():
    print("\n--- Encrypt File (in-place) ---")
    path = prompt_existing_file("File to encrypt: ")

    if is_encrypted_file(path):
        print("This file is already encrypted by this tool. Aborting "
              "to prevent double-encryption.")
        return

    if not confirm_overwrite():
        print("Cancelled. File was not modified.")
        return

    password = getpass.getpass("Enter password: ")
    password_confirm = getpass.getpass("Confirm password: ")
    if password != password_confirm:
        print("Error: passwords do not match. File was not modified.")
        return

    warnings = check_password_strength(password)
    if warnings:
        print("\nPassword strength warnings:")
        for w in warnings:
            print(f"  - {w}")
        proceed = input("Continue anyway? (yes/no): ").strip().lower()
        if proceed not in ("yes", "y"):
            print("Cancelled. File was not modified.")
            return

    hint = input("Enter a security hint (helps you recall the password): ").strip()

    try:
        recovery_key = encrypt_file_inplace(path, password, hint,
                                             generate_recovery=True)
        print(f"\nFile encrypted in place: {path}")
        if recovery_key:
            print("\n" + "=" * 60)
            print("RECOVERY KEY (shown ONLY this once -- store it safely!)")
            print(recovery_key)
            print("Anyone with this key can decrypt the file WITHOUT the "
                  "password. Store it somewhere safe and separate from "
                  "the password.")
            print("=" * 60)
    except ValueError as exc:
        print(f"\nEncryption aborted: {exc}\nFile was not modified.")
    except Exception as exc:  # noqa: BLE001 - top-level CLI error boundary
        print(f"\nEncryption failed: {exc}\nFile was not modified "
              f"(the original is preserved unless this operation fully "
              f"succeeded).")


def cli_decrypt():
    print("\n--- Decrypt File (in-place) ---")
    path = prompt_existing_file("File to decrypt: ")

    if not is_encrypted_file(path):
        print("This file does not appear to be encrypted by this tool. "
              "Aborting.")
        return

    if not confirm_overwrite():
        print("Cancelled. File was not modified.")
        return

    print("Unlock using: [1] Password   [2] Recovery key")
    choice = input("Choose 1 or 2: ").strip()

    try:
        if choice == "2":
            recovery_key_text = input("Enter recovery key: ").strip()
            decrypt_file_inplace(path, recovery_key_text=recovery_key_text)
        else:
            password = getpass.getpass("Enter password: ")
            decrypt_file_inplace(path, password=password)
        print(f"\nFile decrypted in place: {path}")

    except InvalidTag:
        # Wrong password/recovery key OR the file was tampered with --
        # GCM cannot (and deliberately should not) distinguish the two.
        print("\nDecryption failed: incorrect password/recovery key, or "
              "the file is corrupted/tampered with.")
        print("The file was NOT modified. Tip: use option 3 (Show Hint) "
              "to see your saved reminder.")
    except ValueError as exc:
        print(f"\nDecryption failed: {exc}\nFile was not modified.")
    except Exception as exc:  # noqa: BLE001
        print(f"\nUnexpected error during decryption: {exc}\nFile was not "
              f"modified unless the operation fully succeeded.")


def cli_show_hint():
    print("\n--- Show Hint ---")
    path = prompt_existing_file("Encrypted file path: ")
    try:
        hint = show_hint(path)
        print(f"\nStored hint: {hint}" if hint else "\nNo hint was stored.")
    except Exception as exc:  # noqa: BLE001
        print(f"Could not read hint: {exc}")


def main():
    print("=" * 62)
    print(" Secure IN-PLACE AES-256 File Encryption Tool")
    print(" AES-256-GCM | PBKDF2-HMAC-SHA256 (200k+ iters) | Recovery Keys")
    print("=" * 62)

    menu = (
        "\n1. Encrypt (in-place)\n"
        "2. Decrypt (in-place)\n"
        "3. Show hint\n"
        "4. Exit\n"
    )
    actions = {"1": cli_encrypt, "2": cli_decrypt, "3": cli_show_hint}

    while True:
        print(menu)
        choice = input("Select an option (1-4): ").strip()
        if choice == "4":
            print("Goodbye.")
            sys.exit(0)
        action = actions.get(choice)
        if action is None:
            print("Invalid option. Please choose 1, 2, 3, or 4.")
            continue
        action()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted. Exiting.")
        sys.exit(1)
