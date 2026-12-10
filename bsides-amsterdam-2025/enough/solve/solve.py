#!/usr/bin/env python3
from pwn import *

# p = process(["python", "chall.py"])
# p = remote("localhost", 1337)
p = remote("95a84f58950d6909.bsidesams.ctf.place", 1337, ssl=True)

KNOWN = ord("-")  # Only character in token_urlsafe starting with 0b0010....

p.recvuntil(b"Gibberish: ")
ciphertext = bytes.fromhex(p.recvline().decode().strip())
print("Ciphertext:", ciphertext)

key = [None] * 8
for i, c in enumerate(ciphertext):
    if c & 0b11110000 == KNOWN & 0b11110000:
        key_byte = c & 0b00001111 ^ (KNOWN & 0b00001111)
        print(f"Found key byte {i % 8}: {key_byte:04b} ({bytes([c])})")
        if key[i % 8] is None:
            key[i % 8] = key_byte
        else:
            assert key[i % 8] == key_byte

if any(k is None for k in key):
    raise ValueError("Could not recover full key!")

print("Recovered key:", key)
plaintext = xor(ciphertext, key)
print("Recovered plaintext:", plaintext)

p.sendlineafter(b"What does it all mean? ", plaintext)
p.interactive()
