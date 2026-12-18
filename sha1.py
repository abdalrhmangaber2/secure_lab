import struct

MASK = 0xFFFFFFFF

H_INIT = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]


def rot(n, b):
    n &= MASK
    return ((n << b) | (n >> (32 - b))) & MASK


def pad_message(data):
    """Task 1 + Task 2: padding bits + 64-bit length"""
    length_bits = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    data += b"\x80"                              # append bit 1
    while len(data) % 64 != 56:                  # zeros until 448 mod 512
        data += b"\x00"
    data += struct.pack(">Q", length_bits)       # 64-bit length
    return data


def generate_words(chunk):
    """Task 3: 16 words -> 80 words"""
    w = list(struct.unpack(">16I", chunk))
    for i in range(16, 80):
        w.append(rot(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1))
    return w


def process_chunk(chunk, h):
    """Task 4 + Task 5: functions, constants, temp, swap"""
    w = generate_words(chunk)
    a, b, c, d, e = h

    for i in range(80):
        if i < 20:
            f = (b & c) | ((~b & MASK) & d)
            k = 0x5A827999
        elif i < 40:
            f = b ^ c ^ d
            k = 0x6ED9EBA1
        elif i < 60:
            f = (b & c) | (b & d) | (c & d)
            k = 0x8F1BBCDC
        else:
            f = b ^ c ^ d
            k = 0xCA62C1D6

        temp = (rot(a, 5) + f + e + k + w[i]) & MASK
        e = d
        d = c
        c = rot(b, 30)
        b = a
        a = temp

    return [(h[0] + a) & MASK,
            (h[1] + b) & MASK,
            (h[2] + c) & MASK,
            (h[3] + d) & MASK,
            (h[4] + e) & MASK]


def sha1(data):
    """Task 6: hash value = h0 h1 h2 h3 h4"""
    if isinstance(data, str):
        data = data.encode("utf-8")
    data = pad_message(bytes(data))
    h = list(H_INIT)
    for i in range(0, len(data), 64):
        h = process_chunk(data[i:i + 64], h)
    return "".join("%08x" % x for x in h)


def hash_text(text):
    return sha1(text)


def verify(text, digest):
    return sha1(text) == digest.lower()


if __name__ == "__main__":
    text = input("Enter text: ")
    print("SHA-1:", sha1(text))