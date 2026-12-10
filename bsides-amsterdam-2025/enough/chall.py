from secrets import token_bytes, token_urlsafe
from itertools import cycle
import os

FLAG = os.getenv("FLAG", "CTF{f4k3_fl4g_f0r_t3st1ng}")


def xor(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ k for b, k in zip(data, cycle(key)))


# With such a long token, there's no way you can guess it!
plaintext = token_urlsafe(1000).encode()
# 4 bits are enough to obscure the important bits
key = [k & 0b1111 for k in token_bytes(8)]

ciphertext = xor(plaintext, key)
print("Gibberish:", ciphertext.hex())

if __name__ == "__main__":
    if input("What does it all mean? ").encode() == plaintext:
        print("That's right! Here's a flag as a thank you:")
        print(FLAG)
    else:
        print("No... That can't be it.")
