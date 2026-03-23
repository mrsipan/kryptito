import hashlib
import struct


def salsa20_8(input_bytes):
    # Salsa20/8 core (64‑byte input → 64‑byte output)
    state = list(struct.unpack('<16I', input_bytes))
    x = state[:]
    for _ in range(8):
        # quarter rounds – simplified for readability
        def qr(a, b, c, d):
            b ^= ((a + d) << 7) & 0xffffffff | ((a + d) >> 25)
            c ^= ((b + a) << 9) & 0xffffffff | ((b + a) >> 23)
            d ^= ((c + b) << 13) & 0xffffffff | ((c + b) >> 19)
            a ^= ((d + c) << 18) & 0xffffffff | ((d + c) >> 14)
            return a, b, c, d

        # column round
        x[0], x[4], x[8], x[12] = qr(x[0], x[4], x[8], x[12])
        x[1], x[5], x[9], x[13] = qr(x[1], x[5], x[9], x[13])
        x[2], x[6], x[10], x[14] = qr(x[2], x[6], x[10], x[14])
        x[3], x[7], x[11], x[15] = qr(x[3], x[7], x[11], x[15])
        # row round
        x[0], x[5], x[10], x[15] = qr(x[0], x[5], x[10], x[15])
        x[1], x[6], x[11], x[12] = qr(x[1], x[6], x[11], x[12])
        x[2], x[7], x[8], x[13] = qr(x[2], x[7], x[8], x[13])
        x[3], x[4], x[9], x[14] = qr(x[3], x[4], x[9], x[14])
    for i in range(16):
        x[i] = (x[i] + state[i]) & 0xffffffff
    return struct.pack('<16I', *x)


def scrypt_block_mix(B, r):
    X = B[-64:]  # last 64‑byte block
    output = b''
    for i in range(2 * r):
        X = salsa20_8(X)
        block = B[i * 64:(i+1) * 64]
        X = bytes(a ^ b for a, b in zip(X, block))
        if i < r:
            output += X
        else:
            output = X + output  # interleaving
    return output


def scrypt_ro_mix(B, N, r):
    v = [B]
    for _ in range(1, N):
        v.append(scrypt_block_mix(v[-1], r))
    X = B
    for _ in range(N):
        j = int.from_bytes(X[-64:-60], 'little') & (N - 1)
        X = scrypt_block_mix(bytes(a ^ b for a, b in zip(X, v[j])), r)
    return X


def scrypt(password, salt, N, r, p, dkLen):
    # Step 1: B = PBKDF2‑HMAC‑SHA256(password, salt, 1, p * 128 * r)
    B = hashlib.pbkdf2_hmac('sha256', password, salt, 1, p * 128 * r)

    # Step 2: apply ROMix to each block
    result = b''
    for i in range(p):
        block = B[i * 128 * r:(i+1) * 128 * r]
        result += scrypt_ro_mix(block, N, r)

    # Step 3: DK = PBKDF2‑HMAC‑SHA256(password, result, 1, dkLen)
    return hashlib.pbkdf2_hmac('sha256', password, result, 1, dkLen)


class Scrypt:
    def __init__(self, salt, length, n, r, p):
        self._salt = salt
        self._length = length
        self._n = n
        self._r = r
        self._p = p

    def derive(self, key_material):
        return scrypt(
            key_material, self._salt, self._n, self._r, self._p,
            self._length
            )
