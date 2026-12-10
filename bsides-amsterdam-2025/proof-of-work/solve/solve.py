from hashlib import sha256
from pwn import *
import requests

bitcoin_hash = "0000000000000000000000005d6f06154c8685146aa7bc3dc9843876c9cefd0f"

r = requests.get(f"https://mempool.space/api/block/{bitcoin_hash}/header")
block_header = bytes.fromhex(r.text)
plaintext = sha256(block_header).digest()

p = process(["python3", "pow.py"])
p.sendlineafter(b"Plaintext (hex): ", plaintext.hex().encode())

p.interactive()
