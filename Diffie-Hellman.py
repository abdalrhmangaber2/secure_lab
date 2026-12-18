import hashlib
import secrets


def generate_private_key(p):
    return secrets.randbelow(p - 3) + 2  # 2 <= a <= p-2


def generate_public_key(private, p, g):
    return pow(g, private, p)  # X = G^a mod P


def compute_shared_secret(other_public, private, p):
    return pow(other_public, private, p)  # K = Y^a mod P


def secret_to_sdes_key(secret):
    """Shared secret -> 10-bit key string for sdes.py"""
    h = hashlib.sha256(str(secret).encode()).digest()
    return format(int.from_bytes(h, "big") >> (256 - 10), "010b")


def secret_to_des_key(secret):
    """Shared secret -> 8-character key text for des.py"""
    h = hashlib.sha256(str(secret).encode()).hexdigest()
    return h[:8]


if __name__ == "__main__":
    # Public parameters
    P, G = 23, 9

    # Private keys
    a = 4   # User1
    b = 3   # User2
    # a = generate_private_key(P)
    # b = generate_private_key(P)

    # Public values (exchanged over the public channel)
    x = generate_public_key(a, P, G)
    y = generate_public_key(b, P, G)
    print("User1 public value x:", x)
    print("User2 public value y:", y)

    # Shared secret
    ka = compute_shared_secret(y, a, P)
    kb = compute_shared_secret(x, b, P)
    print("User1 secret:", ka)
    print("User2 secret:", kb)
    print("Match:", ka == kb)

    # Derive keys for the other algorithms
    print("S-DES key:", secret_to_sdes_key(ka))
    print("DES key:  ", secret_to_des_key(ka))