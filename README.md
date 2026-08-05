# 🔐 StealthLock

A secure in-place AES-256 file encryption tool built in Python.

## 🚀 Features
- AES-256-GCM encryption
- PBKDF2-HMAC-SHA256 key derivation
- Secure in-place encryption/decryption
- Integrity protection (tamper detection)

## ⚠️ Warning
Do NOT open encrypted files with text editors (nano, vim, etc).
This may corrupt the file and cause decryption failure.

## 🛠️ Usage

```bash
python StealthLock.py
