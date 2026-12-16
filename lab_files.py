
import hashlib
import hmac
import json
import os
from pathlib import Path
import tempfile

from lab_algorithms import HASHES, des_key, dss_sign, dss_verify, rsa_transform, symmetric_key
from lab_ciphers import des_cbc

MAX_FILE_BYTES = 1024 * 1024
FILE_MODES = ("DES", "RSA + DES", "DES + Hash", "DES + DSS")


def serialize(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def read_limited(path, limit=MAX_FILE_BYTES):
    with open(path, "rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"File exceeds the {limit // 1024} KiB lab limit.")
    return data


def atomic_write(path, data):
    path = Path(path)
    filename = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            filename = stream.name
            stream.write(data)
        os.replace(filename, path)
    finally:
        if filename is not None and os.path.exists(filename):
            os.unlink(filename)


def package_tag(key, contents):
    mac_key = hmac.digest(key, b"Secure Data Lab / file authentication v1", "sha256")
    return hmac.new(mac_key, serialize(contents), "sha256").hexdigest()


def encrypt_file(data, filename, mode, keys, hash_name="SHA-256", progress=None):
    if mode not in FILE_MODES:
        raise ValueError("Select a file encryption mode.")
    key = des_key() if mode == "RSA + DES" else symmetric_key(keys, "DES")
    contents = {"version": 1, "mode": mode, "filename": filename}
    if mode == "RSA + DES":
        wrapped = rsa_transform(int.from_bytes(key, "big"), keys.get("RSA", {}))
        contents["wrapped_key"] = str(wrapped)
    ciphertext = des_cbc(data, key, progress=progress)
    contents["ciphertext"] = ciphertext.hex()
    if mode == "DES + Hash":
        contents["hash"] = {"algorithm": hash_name, "digest": hashlib.new(HASHES[hash_name], ciphertext).hexdigest()}
    if mode == "DES + DSS":
        contents["signature"] = dss_sign(ciphertext, keys.get("DSS", {}))
    return serialize({"contents": contents, "tag": package_tag(key, contents)})


def open_package(data, keys, *, decrypt, progress=None):
    try:
        package = json.loads(data)
        contents, tag = package["contents"], package["tag"]
        mode, filename = contents["mode"], contents["filename"]
        if (
            contents["version"] != 1 or mode not in FILE_MODES or not isinstance(tag, str)
            or len(tag) != 64 or not tag.isascii() or not isinstance(filename, str)
            or not filename or filename in (".", "..")
            or any(c in filename for c in '/\\:<>|?*"') or any(ord(c) < 32 for c in filename)
        ):
            raise ValueError
        ciphertext = bytes.fromhex(contents["ciphertext"])
        if len(ciphertext) < 16 or len(ciphertext) % 8 or len(ciphertext) > MAX_FILE_BYTES + 16:
            raise ValueError
        if mode == "RSA + DES":
            wrapped = int(contents["wrapped_key"])
    except (KeyError, ValueError, TypeError, OverflowError, RecursionError) as exc:
        raise ValueError("Invalid or corrupted Secure Data Lab package.") from exc

    if mode == "RSA + DES":
        try:
            key = rsa_transform(wrapped, keys.get("RSA", {}), decrypt=True).to_bytes(8, "big")
        except (ValueError, OverflowError) as exc:
            raise ValueError("Cannot unwrap the session key. Check the RSA private key and package.") from exc
    else:
        key = symmetric_key(keys, "DES")
    if not hmac.compare_digest(tag, package_tag(key, contents)):
        raise ValueError("Integrity check failed. The key is wrong or the package was modified.")

    try:
        if mode == "DES + Hash":
            info = contents["hash"]
            digest = hashlib.new(HASHES[info["algorithm"]], ciphertext).hexdigest()
            if not hmac.compare_digest(info["digest"], digest):
                raise ValueError("Ciphertext hash does not match.")
        elif mode == "DES + DSS" and not dss_verify(ciphertext, contents["signature"], keys.get("DSS", {})):
            raise ValueError("DSS signature does not match. Check the public key.")
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("Invalid integrity metadata in package.") from exc

    plaintext = des_cbc(ciphertext, key, decrypt=True, progress=progress) if decrypt else None
    return filename, plaintext, mode
