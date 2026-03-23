import hashlib


class HashAlgorithm:
    def __init__(self, name, digest_size):
        self.name = name
        self.digest_size = digest_size


class SHA256(HashAlgorithm):
    def __init__(self):
        super().__init__('sha256', 32)


class SHA512(HashAlgorithm):
    def __init__(self):
        super().__init__('sha512', 64)


class Hash:
    def __init__(self, algorithm):
        self._algorithm = algorithm
        self._hash = hashlib.new(algorithm.name)

    def update(self, data):
        self._hash.update(data)

    def finalize(self):
        return self._hash.digest()
