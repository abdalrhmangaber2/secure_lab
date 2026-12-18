import math
import struct

MASK = 0xFFFFFFFF

# K[i] constants
K = [int(abs(math.sin(i + 1)) * 2**32) & MASK for i in range(64)]

# Left shift amounts
S = ([7, 12, 17, 22] * 4 +
     [5, 9, 14, 20] * 4 +
     [4, 11, 16, 23] * 4 +
     [6, 10, 15, 21] * 4)

# Initial buffers
A0 = 0x67452301
B0 = 0xEFCDAB89
C0 = 0x98BADCFE
D0 = 0x10325476


def left_rotate(x, n):
    x &= MASK
    return ((x << n) | (x >> (32 - n))) & MASK


def F(b, c, d):
    return (b & c) | (~b & d)


def G(b, c, d):
    return (b & d) | (c & ~d)


def H(b, c, d):
    return b ^ c ^ d


def I(b, c, d):
    return c ^ (b | ~d)


def pad_message(data):
    length_bits = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    data += b"\x80"                          # append bit 1
    while len(data) % 64 != 56:              # pad with zeros until 448 mod 512
        data += b"\x00"
    data += struct.pack("<Q", length_bits)   # append 64-bit length
    return data


def round_step(i, a, b, c, d, M, func, g):
    """One operation: R = B + ((A + f(B,C,D) + M[g] + K[i]) <<< s)"""
    r = (b + left_rotate(a + func(b, c, d) + M[g] + K[i], S[i])) & MASK
    return d, r, b, c  # A = D, B = R, C = B, D = C


def md5_first_round(M, a=A0, b=B0, c=C0, d=D0):
    """Round 1 only (16 operations with F)"""
    for i in range(16):
        a, b, c, d = round_step(i, a, b, c, d, M, F, i)
    return a, b, c, d


def md5_block(block, state):
    M = list(struct.unpack("<16I", block))   # 16 sub-blocks of 32 bits
    a, b, c, d = state

    for i in range(64):
        if i < 16:
            func, g = F, i
        elif i < 32:
            func, g = G, (5 * i + 1) % 16
        elif i < 48:
            func, g = H, (3 * i + 5) % 16
        else:
            func, g = I, (7 * i) % 16
        a, b, c, d = round_step(i, a, b, c, d, M, func, g)

    return [(state[0] + a) & MASK,
            (state[1] + b) & MASK,
            (state[2] + c) & MASK,
            (state[3] + d) & MASK]


def md5(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    data = pad_message(bytes(data))
    state = [A0, B0, C0, D0]
    for i in range(0, len(data), 64):
        state = md5_block(data[i:i + 64], state)
    return struct.pack("<4I", *state).hex()


def hash_text(text):
    return md5(text)


def verify(text, digest):
    return md5(text) == digest.lower()


if __name__ == "__main__":
    text = input("Enter text: ")
    digest = md5(text)
    print("MD5:", digest)

    import hashlib
    print("hashlib:", hashlib.md5(text.encode("utf-8")).hexdigest())
    print("Match:", digest == hashlib.md5(text.encode("utf-8")).hexdigest())