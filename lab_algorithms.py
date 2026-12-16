
from dataclasses import dataclass, field, replace
import hashlib
import hmac
import math
import secrets

from lab_ciphers import des_cbc, des_round_keys, sdes, sdes_round_keys

HASHES = {"MD5": "md5", "SHA-1": "sha1", "SHA-256": "sha256"}
DSS_P, DSS_Q, DSS_G = 4294967087, 2147483543, 4


def probable_prime(number):
    if number < 2:
        return False
    if number % 2 == 0:
        return number == 2
    factor = number - 1
    rounds = 0
    while factor % 2 == 0:
        factor //= 2
        rounds += 1
    for base in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
        if base % number == 0:
            continue
        value = pow(base, factor, number)
        if value in (1, number - 1):
            continue
        for _ in range(rounds - 1):
            value = value * value % number
            if value == number - 1:
                break
        else:
            return False
    return True


def generate_prime(bits):
    while True:
        number = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if probable_prime(number):
            return number


def des_key():
    return bytes(value | (1 - bin(value).count("1") % 2)
                 for byte in secrets.token_bytes(8) for value in (byte & 254,))


def generate_keys(algorithm):
    if algorithm == "S-DES":
        key = secrets.randbits(10)
        return {"key": key}, [f"Key: {key:010b}", *[f"K{i}: {subkey:08b}" for i, subkey in enumerate(sdes_round_keys(key), 1)]]
    if algorithm == "DES":
        key = des_key()
        return {"key": key.hex()}, [f"Key: {key.hex()}", *[f"K{i:02}: {subkey:012X}" for i, subkey in enumerate(des_round_keys(key), 1)]]
    if algorithm == "RSA":
        e = 65537
        while True:
            p, q = generate_prime(40), generate_prime(40)
            phi = (p - 1) * (q - 1)
            if p != q and math.gcd(phi, e) == 1:
                break
        key = {"p": p, "q": q, "n": p * q, "phi": phi, "e": e, "d": pow(e, -1, phi)}
    elif algorithm == "DH":
        while True:
            q = generate_prime(15)
            p = 2 * q + 1
            if probable_prime(p):
                break
        g = 2
        while pow(g, 2, p) == 1 or pow(g, q, p) == 1:
            g += 1
        key = {"p": p, "g": g, "a": secrets.randbelow(p - 3) + 2, "b": secrets.randbelow(p - 3) + 2}
        key.update(dh_exchange(key))
    elif algorithm == "DSS":
        x = secrets.randbelow(DSS_Q - 1) + 1
        key = {"p": DSS_P, "q": DSS_Q, "g": DSS_G, "x": x, "y": pow(DSS_G, x, DSS_P)}
    else:
        raise ValueError(f"{algorithm} does not need a key.")
    return key, [f"{name} = {value}" for name, value in key.items()]


def integer(key, name, minimum, maximum):
    value = key.get(name)
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"Invalid or missing key field: {name}.")
    return value


def symmetric_key(keys, algorithm):
    key = keys.get(algorithm, {})
    if algorithm == "S-DES":
        return integer(key, "key", 0, 1023)
    value = key.get("key")
    if not isinstance(value, str) or len(value) != 16:
        raise ValueError("Generate or import a DES key (16 hex digits).")
    return bytes.fromhex(value)


def rsa_transform(value, key, *, decrypt=False):
    n = integer(key, "n", 3, 2**4096 - 1)
    if type(value) is not int or not 0 <= value < n:
        raise ValueError("RSA input must be an integer between 0 and n - 1.")
    exponent = integer(key, "d" if decrypt else "e", 2, n - 1)
    return pow(value, exponent, n)


def dh_exchange(key):
    p = integer(key, "p", 5, 65535)
    g = integer(key, "g", 2, p - 2)
    alice = integer(key, "a", 2, p - 2)
    bob = integer(key, "b", 2, p - 2)
    public_a, public_b = pow(g, alice, p), pow(g, bob, p)
    shared = pow(public_b, alice, p)
    return {"A": public_a, "B": public_b, "shared": shared}


def dss_hash(data):
    digest = hashlib.sha256(data).digest()
    return int.from_bytes(digest, "big") >> (8 * len(digest) - DSS_Q.bit_length())


def dss_sign(data, key):
    x = integer(key, "x", 1, DSS_Q - 1)
    z = dss_hash(data)
    while True:
        nonce = secrets.randbelow(DSS_Q - 1) + 1
        r = pow(DSS_G, nonce, DSS_P) % DSS_Q
        s = pow(nonce, -1, DSS_Q) * (z + x * r) % DSS_Q
        if r and s:
            return {"r": r, "s": s}


def dss_verify(data, signature, key):
    y = integer(key, "y", 2, DSS_P - 1)
    if pow(y, DSS_Q, DSS_P) != 1:
        raise ValueError("Invalid DSS public key.")
    r = integer(signature, "r", 1, DSS_Q - 1)
    s = integer(signature, "s", 1, DSS_Q - 1)
    w = pow(s, -1, DSS_Q)
    value = pow(DSS_G, dss_hash(data) * w % DSS_Q, DSS_P) * pow(y, r * w % DSS_Q, DSS_P) % DSS_P
    return value % DSS_Q == r


@dataclass
class Payload:
    data: bytes
    keys: dict
    metadata: dict = field(default_factory=dict)
    trace: list = field(default_factory=list)


@dataclass(frozen=True)
class Step:
    algorithm: str
    action: str

    def apply(self, payload, visualize=False):
        data, keys = payload.data, payload.keys
        metadata = dict(payload.metadata)
        trace = []
        if self.algorithm in HASHES and self.action == "Hash":
            digest = hashlib.new(HASHES[self.algorithm], data).digest()
            metadata["digest"] = {self.algorithm: digest.hex()}
            data = digest
        elif self.algorithm in ("DES", "S-DES") and self.action in ("Encrypt", "Decrypt"):
            cipher = des_cbc if self.algorithm == "DES" else sdes
            data = cipher(data, symmetric_key(keys, self.algorithm), self.action == "Decrypt", trace if visualize else None)
            if self.action == "Encrypt":
                metadata["ciphertext"] = data.hex()
        elif self.algorithm == "RSA" and self.action in ("Encrypt", "Decrypt"):
            try:
                number = int(data.decode("ascii"), 10)
            except (ValueError, UnicodeError) as exc:
                raise ValueError("RSA expects a decimal integer as input.") from exc
            data = str(rsa_transform(number, keys.get("RSA", {}), decrypt=self.action == "Decrypt")).encode()
        elif self.algorithm == "DH" and self.action == "Exchange":
            parameters = keys.get("DH", {})
            exchange = dh_exchange(parameters)
            metadata["DH"] = exchange
            shared = exchange["shared"].to_bytes(2, "big")
            context = f"{parameters['p']}:{parameters['g']}:{exchange['A']}:{exchange['B']}".encode()
            derived = hmac.digest(shared, b"Secure Data Lab / DH to DES / " + context, "sha256")[:8]
            keys = {**keys, "DES": {"key": derived.hex()}}
        elif self.algorithm == "DSS" and self.action == "Sign":
            metadata["signature"] = dss_sign(data, keys.get("DSS", {}))
        elif self.algorithm == "DSS" and self.action == "Verify":
            if "signature" not in metadata:
                raise ValueError("Enter a DSS signature before verifying.")
            metadata["verified"] = dss_verify(data, metadata["signature"], keys.get("DSS", {}))
        else:
            raise ValueError(f"Unsupported operation: {self.algorithm} {self.action}.")
        return replace(payload, data=data, keys=keys, metadata=metadata, trace=payload.trace + trace)


def run_pipeline(payload, steps, visualize=False):
    if len(steps) < 2:
        raise ValueError("Add at least two pipeline steps.")
    for number, step in enumerate(steps, 1):
        size = len(payload.trace)
        try:
            payload = step.apply(payload, visualize)
        except ValueError as exc:
            raise ValueError(f"Stage {number} ({step.algorithm} {step.action}): {exc}") from exc
        preview = payload.data[:32].hex()
        suffix = "..." if len(payload.data) > 32 else ""
        line = f"{number}. {step.algorithm} {step.action} -> {len(payload.data)} bytes | {preview}{suffix}"
        payload.trace.insert(size, line)
    return payload
