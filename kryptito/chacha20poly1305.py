import struct


def rotl(x, n):
    return ((x << n) & 0xffffffff) | (x >> (32 - n))


def chacha20_quarter_round(a, b, c, d):
    a = (a + b) & 0xffffffff
    d ^= a
    d = rotl(d, 16)
    c = (c + d) & 0xffffffff
    b ^= c
    b = rotl(b, 12)
    a = (a + b) & 0xffffffff
    d ^= a
    d = rotl(d, 8)
    c = (c + d) & 0xffffffff
    b ^= c
    b = rotl(b, 7)
    return a, b, c, d


def chacha20_block(key, counter, nonce):
    constants = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
    key_words = [
        int.from_bytes(key[i:i + 4], 'little') for i in range(0, 32, 4)
        ]
    counter_word = counter & 0xffffffff
    nonce_words = [
        int.from_bytes(nonce[i:i + 4], 'little')
        for i in range(0, 12, 4)
        ]
    state = constants + key_words + [counter_word] + nonce_words
    working = state[:]

    for _ in range(10):
        # column rounds
        working[0], working[4], working[8], working[
            12] = chacha20_quarter_round(
                working[0], working[4], working[8], working[12]
                )
        working[1], working[5], working[9], working[
            13] = chacha20_quarter_round(
                working[1], working[5], working[9], working[13]
                )
        working[2], working[6], working[10], working[
            14] = chacha20_quarter_round(
                working[2], working[6], working[10], working[14]
                )
        working[3], working[7], working[11], working[
            15] = chacha20_quarter_round(
                working[3], working[7], working[11], working[15]
                )
        # diagonal rounds
        working[0], working[5], working[10], working[
            15] = chacha20_quarter_round(
                working[0], working[5], working[10], working[15]
                )
        working[1], working[6], working[11], working[
            12] = chacha20_quarter_round(
                working[1], working[6], working[11], working[12]
                )
        working[2], working[7], working[8], working[
            13] = chacha20_quarter_round(
                working[2], working[7], working[8], working[13]
                )
        working[3], working[4], working[9], working[
            14] = chacha20_quarter_round(
                working[3], working[4], working[9], working[14]
                )

    # add original state
    for i in range(16):
        working[i] = (working[i] + state[i]) & 0xffffffff

    return b''.join(struct.pack('<I', w) for w in working)


def chacha20_encrypt(key, counter, nonce, plaintext):
    keystream = b''
    for i in range((len(plaintext) + 63) // 64):
        keystream += chacha20_block(key, counter + i, nonce)
    return bytes(
        a ^ b for a, b in zip(plaintext, keystream[:len(plaintext)])
        )


def poly1305(key, message):
    r = int.from_bytes(key[:16], 'little')
    s = int.from_bytes(key[16:], 'little')
    r &= 0x0ffffffc0ffffffc0ffffffc0fffffff
    accumulator = 0
    for i in range(0, len(message), 16):
        block = message[i:i + 16]
        n = int.from_bytes(block.ljust(16, b'\x00'), 'little')
        n |= 1 << (8 * len(block))
        accumulator = (accumulator+n) % (1 << 130)
        accumulator = (accumulator*r) % (1 << 130)
    accumulator = (accumulator+s) % (1 << 128)
    return accumulator.to_bytes(16, 'little')


def bytes_equal(a, b):
    if len(a) != len(b):
        return False
    result = 0
    for x, y in zip(a, b):
        result |= x ^ y
    return result == 0


class ChaCha20Poly1305:
    def __init__(self, key):
        if len(key) != 32:
            raise ValueError("Key must be 32 bytes")
        self._key = key

    def _poly_key(self, nonce):
        return chacha20_block(self._key, 0, nonce)[:32]

    def encrypt(self, nonce, data, associated_data):
        if len(nonce) != 12:
            raise ValueError("Nonce must be 12 bytes")

        poly_key = self._poly_key(nonce)
        ciphertext = chacha20_encrypt(self._key, 1, nonce, data)

        # compute tag
        aad_len = len(associated_data)
        ct_len = len(ciphertext)
        aad_padded = associated_data + b'\x00' * (
            (16 - aad_len%16) % 16
            )
        ct_padded = ciphertext + b'\x00' * ((16 - ct_len%16) % 16)
        len_block = struct.pack('<QQ', aad_len, ct_len)
        tag = poly1305(poly_key, aad_padded + ct_padded + len_block)

        return ciphertext + tag

    def decrypt(self, nonce, data, associated_data):
        if len(nonce) != 12:
            raise ValueError("Nonce must be 12 bytes")
        if len(data) < 16:
            raise ValueError("Data too short")

        ciphertext = data[:-16]
        tag = data[-16:]

        poly_key = self._poly_key(nonce)

        aad_len = len(associated_data)
        ct_len = len(ciphertext)
        aad_padded = associated_data + b'\x00' * (
            (16 - aad_len%16) % 16
            )
        ct_padded = ciphertext + b'\x00' * ((16 - ct_len%16) % 16)
        len_block = struct.pack('<QQ', aad_len, ct_len)
        computed_tag = poly1305(
            poly_key, aad_padded + ct_padded + len_block
            )

        if not bytes_equal(tag, computed_tag):
            raise ValueError("Invalid tag")

        return chacha20_encrypt(self._key, 1, nonce, ciphertext)
