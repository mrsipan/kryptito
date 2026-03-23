import hashlib
import hmac


class HKDF:
    def __init__(self, algorithm, length, salt, info):
        self._algorithm = algorithm
        self._length = length
        self._salt = salt
        self._info = info
        self._digest_size = algorithm.digest_size

    def _extract(self, key_material):
        salt = self._salt if self._salt is not None else bytes(
            self._digest_size
            )
        return hmac.new(
            salt, key_material, hashlib.new(self._algorithm.name)
            ).digest()

    def _expand(self, prk):
        blocks = (
            self._length + self._digest_size - 1
            ) // self._digest_size
        output = b''
        previous = b''
        for i in range(1, blocks + 1):
            previous = hmac.new(
                prk, previous + self._info + bytes([i]),
                hashlib.new(self._algorithm.name)
                ).digest()
            output += previous
        return output[:self._length]

    def derive(self, key_material):
        prk = self._extract(key_material)
        return self._expand(prk)
