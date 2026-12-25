#!/usr/bin/env python3
"""Print one new v3 onion address for a test: a random 32-byte key, the version byte 3 and its
checksum. Nobody holds the private key, so no service runs at this address. Use it for test
constants and add it to tests/test_onions.txt. Usage: gen-onion-address.py [count]."""
import base64
import hashlib
import os
import sys


def address(key: bytes) -> str:
    check = hashlib.sha3_256(b".onion checksum" + key + b"\x03").digest()[:2]
    return base64.b32encode(key + check + b"\x03").decode().lower() + ".onion"


def main() -> int:
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    for _ in range(n):
        print(address(os.urandom(32)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
