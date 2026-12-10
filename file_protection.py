"""Password-based authenticated encryption of one explicitly selected file."""
import argparse
import getpass
import os
from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

MAGIC = b'WFP1'
ITERATIONS = 600_000
MAX_BYTES = 10 * 1024 * 1024


def derive_key(password, salt):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                      salt=salt, iterations=ITERATIONS).derive(password.encode('utf-8'))


def protect(data, password):
    if not password:
        raise ValueError('Password cannot be empty.')
    salt, nonce = os.urandom(16), os.urandom(12)
    header = MAGIC + salt + nonce
    return header + AESGCM(derive_key(password, salt)).encrypt(nonce, data, header)


def restore(blob, password):
    if len(blob) < 48 or blob[:4] != MAGIC:
        raise ValueError('Invalid encrypted file format.')
    header = blob[:32]
    salt, nonce = header[4:20], header[20:32]
    return AESGCM(derive_key(password, salt)).decrypt(nonce, blob[32:], header)


def process(mode, source, destination, password):
    source, destination = Path(source), Path(destination)
    if not source.is_file() or source.is_symlink():
        raise ValueError('Select a regular input file.')
    if source.resolve() == destination.resolve() or destination.exists():
        raise ValueError('Output must be a new file; existing files are preserved.')
    limit = MAX_BYTES + (48 if mode == 'decrypt' else 0)
    with source.open('rb') as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError('File exceeds the 10 MiB demonstration limit.')
    result = protect(data, password) if mode == 'encrypt' else restore(data, password)
    with destination.open('xb') as stream:
        stream.write(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['encrypt', 'decrypt'])
    parser.add_argument('source')
    parser.add_argument('destination')
    args = parser.parse_args()
    try:
        password = getpass.getpass('Demo passphrase (hidden): ')
        if args.mode == 'encrypt':
            if len(password) < 16:
                raise ValueError('Use a passphrase of at least 16 characters.')
            if password != getpass.getpass('Confirm passphrase: '):
                raise ValueError('Passphrases do not match.')
        process(args.mode, args.source, args.destination, password)
        print('SUCCESS:', args.mode, '| Output:', args.destination)
        if args.mode == 'decrypt':
            print('Authentication tag verified successfully.')
        print('Original input preserved.')
    except InvalidTag:
        print('FAILED: Wrong passphrase or modified ciphertext. No output written.')
        return 1
    except (ValueError, OSError) as exc:
        print('FAILED:', exc)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
