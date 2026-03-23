import os

# Curve25519 parameters
BASE_POINT = 9
PRIME = 2**255 - 19


def decode_scalar(s):
    k = int.from_bytes(s, 'little')
    # clamp
    k &= ~7
    k &= ~(1 << 255)
    k |= (1 << 254)
    return k


def decode_public_key(p):
    return int.from_bytes(p, 'little') % PRIME


def encode_u32(n):
    return n.to_bytes(32, 'little')


def x25519(k, u):
    """Scalar multiplication on Curve25519."""
    x1 = u
    x2 = 1
    z2 = 0
    x3 = u
    z3 = 1
    swap = 0

    for t in range(255, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = k_t

        # Montgomery step
        A = (x2+z2) % PRIME
        A = (A*A) % PRIME
        B = (x2-z2) % PRIME
        B = (B*B) % PRIME
        C = (A-B) % PRIME
        x2 = (A*B) % PRIME
        z2 = (C * (B + (121665*C) % PRIME)) % PRIME

        D = (x3+z3) % PRIME
        D = (D*D) % PRIME
        E = (x3-z3) % PRIME
        E = (E*E) % PRIME
        F = (D-E) % PRIME
        x3 = (D*E) % PRIME
        z3 = (F * (E + (121665*F) % PRIME)) % PRIME
        x3 = (x3*x1) % PRIME
        z3 = (z3*x1) % PRIME

    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2

    return (x2 * pow(z2, PRIME - 2, PRIME)) % PRIME


class X25519PrivateKey:
    def __init__(self, private_bytes):
        self._private_bytes = private_bytes
        self._scalar = decode_scalar(private_bytes)
        self._public_key = X25519PublicKey(
            x25519(self._scalar, BASE_POINT)
            )

    @classmethod
    def generate(cls):
        return cls(os.urandom(32))

    @classmethod
    def from_private_bytes(cls, data):
        if len(data) != 32:
            raise ValueError("Private key must be 32 bytes")
        return cls(data)

    def private_bytes(self):
        return self._private_bytes

    def public_key(self):
        return self._public_key

    def exchange(self, peer_public_key):
        if not isinstance(peer_public_key, X25519PublicKey):
            raise TypeError("peer_public_key must be X25519PublicKey")
        shared = x25519(self._scalar, peer_public_key._public_int)
        return shared.to_bytes(32, 'little')


class X25519PublicKey:
    def __init__(self, public_int):
        self._public_int = public_int

    @classmethod
    def from_public_bytes(cls, data):
        if len(data) != 32:
            raise ValueError("Public key must be 32 bytes")
        return cls(decode_public_key(data))

    def public_bytes(self):
        return encode_u32(self._public_int)
