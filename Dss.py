import random
import secrets

from sha1 import sha1


# ---------- Prime generation ----------
def is_prime(n, rounds=25):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = random.randrange(2, n - 1)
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
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(p):
            return p


# ---------- Global public key PU(g) = (p, q, g) ----------
def generate_global_params(L=512, N=160):
    q = random_prime(N)
    while True:
        k = secrets.randbits(L - N) | (1 << (L - N - 1))
        p = k * q + 1
        if p.bit_length() == L and is_prime(p):
            break
    h = 2
    g = pow(h, (p - 1) // q, p)
    while g == 1:
        h += 1
        g = pow(h, (p - 1) // q, p)
    return p, q, g


# ---------- Sender keys ----------
def generate_keys(params):
    p, q, g = params
    x = secrets.randbelow(q - 2) + 1   # private key PR(a)
    y = pow(g, x, p)                   # public key
    return x, y


def hash_message(message, q):
    digest = sha1(message)
    n = q.bit_length()
    z = int(digest, 16)
    if z.bit_length() > n:
        z >>= (160 - n)
    return z


# ---------- Sender side: signature function ----------
def sign(message, private_key, params):
    p, q, g = params
    z = hash_message(message, q)       # hash code
    while True:
        k = secrets.randbelow(q - 2) + 1   # random number k
        r = pow(g, k, p) % q
        if r == 0:
            continue
        s = (pow(k, -1, q) * (z + private_key * r)) % q
        if s != 0:
            return r, s


# ---------- Receiver side: verification function ----------
def verify(message, signature, public_key, params):
    p, q, g = params
    r, s = signature
    if not (0 < r < q and 0 < s < q):
        return False
    z = hash_message(message, q)
    w = pow(s, -1, q)
    u1 = (z * w) % q
    u2 = (r * w) % q
    v = (pow(g, u1, p) * pow(public_key, u2, p)) % p % q
    return v == r                      # compare with r


# ---------- Optional: ECDSA using the ecdsa library (pip install ecdsa) ----------
def ecdsa_demo(message=b"Security"):
    from ecdsa import SigningKey
    private_key = SigningKey.generate()
    public_key = private_key.verifying_key
    signature = private_key.sign(message)
    return public_key.verify(signature, message)   # built-in verification


if __name__ == "__main__":
    params = generate_global_params()
    x, y = generate_keys(params)

    message = input("Enter message: ")
    r, s = sign(message, x, params)
    print("Signature r:", r)
    print("Signature s:", s)
    print("Valid signature:   ", verify(message, (r, s), y, params))
    print("Tampered message:  ", verify(message + "!", (r, s), y, params))