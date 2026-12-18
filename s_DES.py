P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
P8 = [6, 3, 7, 4, 8, 5, 10, 9]
IP = [2, 6, 3, 1, 4, 8, 5, 7]
IP_INV = [4, 1, 3, 5, 7, 2, 8, 6]
EP = [4, 1, 2, 3, 2, 3, 4, 1]
P4 = [2, 4, 3, 1]

S0 = [[1, 0, 3, 2],
      [3, 2, 1, 0],
      [0, 2, 1, 3],
      [3, 1, 3, 2]]

S1 = [[0, 1, 2, 3],
      [2, 0, 1, 3],
      [3, 0, 1, 0],
      [2, 1, 0, 3]]


def permute(bits, table):
    return "".join(bits[i - 1] for i in table)


def xor(a, b):
    return "".join(str(int(x) ^ int(y)) for x, y in zip(a, b))


def left_shift(bits, n):
    return bits[n:] + bits[:n]


def generate_keys(key10):
    p10 = permute(key10, P10)
    l, r = p10[:5], p10[5:]
    l, r = left_shift(l, 1), left_shift(r, 1)
    k1 = permute(l + r, P8)
    l, r = left_shift(l, 2), left_shift(r, 2)
    k2 = permute(l + r, P8)
    return k1, k2


def sbox(bits, box):
    row = int(bits[0] + bits[3], 2)
    col = int(bits[1] + bits[2], 2)
    return format(box[row][col], "02b")


def f(right, key):
    x = xor(permute(right, EP), key)
    s = sbox(x[:4], S0) + sbox(x[4:], S1)
    return permute(s, P4)


def fk(bits, key):
    l, r = bits[:4], bits[4:]
    return xor(l, f(r, key)) + r


def sdes_block(bits8, k_first, k_second):
    bits = permute(bits8, IP)
    bits = fk(bits, k_first)
    bits = bits[4:] + bits[:4]  # swap
    bits = fk(bits, k_second)
    return permute(bits, IP_INV)


def encrypt_bits(plain8, key10):
    k1, k2 = generate_keys(key10)
    return sdes_block(plain8, k1, k2)


def decrypt_bits(cipher8, key10):
    k1, k2 = generate_keys(key10)
    return sdes_block(cipher8, k2, k1)


def encrypt_text(text, key10):
    return "".join(encrypt_bits(format(b, "08b"), key10) for b in text.encode("utf-8"))


def decrypt_text(cipher_bits, key10):
    data = bytes(int(decrypt_bits(cipher_bits[i:i + 8], key10), 2)
                 for i in range(0, len(cipher_bits), 8))
    return data.decode("utf-8")


if __name__ == "__main__":
    key = "1010000010"  # 10-bit key
    text = input("Enter text: ")

    cipher = encrypt_text(text, key)
    print("Cipher (bits):", cipher)
    print("Decrypted:    ", decrypt_text(cipher, key))