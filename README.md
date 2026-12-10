# File Protection Utility

A command-line tool for encrypting and decrypting individual local files using AES-256-GCM and PBKDF2-HMAC-SHA256.

## Setup

```sh
python -m pip install -r requirements.txt
```

## Usage

```sh
python file_protection.py encrypt sample.txt sample.enc
python file_protection.py decrypt sample.enc restored.txt
python -m unittest test_protection -v
```

Enter the same fictional passphrase for both operations. Encryption asks for confirmation. Existing files are never overwritten. Use new output filenames for repeat demonstrations.

## Design

PBKDF2 derives a 32-byte key from the passphrase with a random 16-byte salt and 600,000 iterations. AES-GCM uses a fresh 12-byte nonce and produces an authentication tag. The encrypted format stores a four-byte version marker, salt, nonce and authenticated ciphertext (including the tag). The header is authenticated as associated data. Decryption verifies the tag before writing any plaintext. The password is not stored.
 
The CLI requires a min 16-character passphrase for encipherment. This is a demonstration policy, not a guarantee of strength. Tests cover round-trip recovery, incorrect passwords, modified ciphertext, random encryption parameters and overwrite prevention.

## Limitations

This educational utility handles one explicit file at a time, with a 10 MiB input limit, and keeps the original file. It loads the file into memory. It is not a secure deletion tool or a substitute for an audited storage system. Lost passphrases cannot be recovered by this utility. Use only fictional sample data for public demonstrations. The format version fixes the KDF settings; changing those settings requires a new format version or compatibility handling.
