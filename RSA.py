import math
import random


def is_prime(n):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits):
    while True:
        p = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(p):
            return p


def generate_keys(p=53, q=59, e=3):
    n = p * q
    phi = (p - 1) * (q - 1)
    while math.gcd(e, phi) != 1:
        e += 2
    d = pow(e, -1, phi)  # e*d = 1 (mod phi)
    return (n, e), (n, d)  # public key, private key


def generate_random_keys(bits=16):
    while True:
        p, q = random_prime(bits), random_prime(bits)
        if p != q:
            return generate_keys(p, q, 65537)


def encrypt_number(m, public_key):
    n, e = public_key
    return pow(m, e, n)  # c = m^e mod n


def decrypt_number(c, private_key):
    n, d = private_key
    return pow(c, d, n)  # m = c^d mod n


def encrypt_text(text, public_key):
    if public_key[0] <= 255:
        raise ValueError("n must be greater than 255")
    return " ".join(str(encrypt_number(b, public_key)) for b in text.encode("utf-8"))


def decrypt_text(cipher, private_key):
    data = bytes(decrypt_number(int(c), private_key) for c in cipher.split())
    return data.decode("utf-8")


if __name__ == "__main__":
    public_key, private_key = generate_keys(53, 59, 3)
    # public_key, private_key = generate_random_keys(16)

    print("Public key :", public_key)
    print("Private key:", private_key)

    text = input("Enter text: ")
    cipher = encrypt_text(text, public_key)
    print("Cipher:   ", cipher)
    print("Decrypted:", decrypt_text(cipher, private_key))