from hashlib import sha256
import os

FLAG = os.getenv("FLAG", "CTF{f4k3_fl4g_f0r_t3st1ng}")
DIFFICULTY = 24

plaintext = bytes.fromhex(input("Plaintext (hex): "))

hash = sha256(plaintext).hexdigest()
if hash.endswith("0"*DIFFICULTY):
    print(FLAG)
else:
    print("Not enough work!",
          f"{hash} needs to end with {'0'*DIFFICULTY} ({DIFFICULTY} zeros).")
