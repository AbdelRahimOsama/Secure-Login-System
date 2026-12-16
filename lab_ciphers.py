
import secrets

IP = (58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
      57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7)
FP = tuple(IP.index(i) + 1 for i in range(1, 65))
E = (32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,
     16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1)
P = (16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25)
PC1 = (57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,
       63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4)
PC2 = (14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
       41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32)
SHIFTS = (1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1)
S_BOXES = (
    "e4d12fb83a6c5907 0f74e2d1a6cb9538 41e8d62bfc973a50 fc8249175b3ea06d",
    "f18e6b34972dc05a 3d47f28ec01a69b5 0e7ba4d158c6932f d8a13f42b67c05e9",
    "a09e63f51dc7b428 d709346a285ecbf1 d6498f30b12c5ae7 1ad069874fe3b52c",
    "7de3069a1285bc4f d8b56f03472c1ae9 a690cb7df13e5284 3f06a1d8945bc72e",
    "2c417ab6853fd0e9 eb2c47d150fa3986 421bad78f9c5630e b8c71e2d6f09a453",
    "c1af92680d34e75b af427c9561de0b38 9ef528c3704a1db6 432c95fabe17608d",
    "4b2ef08d3c975a61 d0b7491ae35c2f86 14bdc37eaf680592 6bd814a7950fe23c",
    "d2846fb1a93e50c7 1fd8a374c56b0e92 7b419ce206adf358 21e74a8dfc90356b",
)
SDES_IP = (2,6,3,1,4,8,5,7)
SDES_FP = (4,1,3,5,7,2,8,6)
SDES_BOXES = ("1032 3210 0213 3132", "0123 2013 3010 2103")


def permute(value, width, positions):
    result = 0
    for position in positions:
        result = (result << 1) | ((value >> (width - position)) & 1)
    return result


def rotate(value, count, width):
    return ((value << count) | (value >> (width - count))) & ((1 << width) - 1)


def des_round_keys(key):
    if type(key) is not bytes or len(key) != 8:
        raise ValueError("DES requires an eight-byte key (16 hex digits).")
    seed = permute(int.from_bytes(key, "big"), 64, PC1)
    left, right = seed >> 28, seed & 0xfffffff
    keys = []
    for shift in SHIFTS:
        left, right = rotate(left, shift, 28), rotate(right, shift, 28)
        keys.append(permute((left << 28) | right, 56, PC2))
    return keys


def sdes_round_keys(key):
    if type(key) is not int or not 0 <= key < 1024:
        raise ValueError("S-DES requires a ten-bit key.")
    seed = permute(key, 10, (3,5,2,7,4,10,1,9,8,6))
    left, right = seed >> 5, seed & 31
    keys = []
    for shift in (1, 2):
        left, right = rotate(left, shift, 5), rotate(right, shift, 5)
        keys.append(permute((left << 5) | right, 10, (6,3,7,4,8,5,10,9)))
    return keys


def sbox_values(box, width):
    rows = box.split()
    return tuple(int(rows[((value >> (width - 2)) & 2) | (value & 1)]
                          [(value >> 1) & ((1 << (width - 2)) - 1)], 16)
                 for value in range(1 << width))


DES_SP = tuple(
    tuple(permute(value << (28 - index * 4), 32, P) for value in sbox_values(box, 6))
    for index, box in enumerate(S_BOXES)
)
DES_EXPANSION = tuple(
    tuple(permute(byte << shift, 32, E) for byte in range(256))
    for shift in (24, 16, 8, 0)
)
SDES_S = tuple(sbox_values(box, 4) for box in SDES_BOXES)


def des_block(block, keys, trace=None):
    value = permute(block, 64, IP)
    left, right = value >> 32, value & 0xffffffff
    exp_high, exp_mid_high, exp_mid_low, exp_low = DES_EXPANSION
    for index, key in enumerate(keys, 1):
        expanded = (
            exp_high[right >> 24] | exp_mid_high[(right >> 16) & 255]
            | exp_mid_low[(right >> 8) & 255] | exp_low[right & 255]
        ) ^ key
        substituted = 0
        for box, lookup in enumerate(DES_SP):
            substituted |= lookup[(expanded >> (42 - box * 6)) & 63]
        left, right = right, left ^ substituted
        if trace is not None:
            trace.append(f"Round {index:02}: L={left:08X} R={right:08X}")
    return permute((right << 32) | left, 64, FP)


def sdes(data, key, decrypt=False, trace=None):
    keys = sdes_round_keys(key)
    if decrypt:
        keys.reverse()
    result = bytearray()
    for byte_index, byte in enumerate(data):
        value = permute(byte, 8, SDES_IP)
        left, right = value >> 4, value & 15
        for index, subkey in enumerate(keys, 1):
            expanded = permute(right, 4, (4,1,2,3,2,3,4,1)) ^ subkey
            combined = (SDES_S[0][expanded >> 4] << 2) | SDES_S[1][expanded & 15]
            left, right = right, left ^ permute(combined, 4, (2,4,3,1))
            if trace is not None and byte_index == 0:
                trace.append(f"Round {index}: L={left:04b} R={right:04b}")
        result.append(permute((right << 4) | left, 8, SDES_FP))
    return bytes(result)


def des_cbc(data, key, decrypt=False, trace=None, progress=None):
    keys = des_round_keys(key)
    if decrypt:
        if len(data) < 16 or len(data) % 8:
            raise ValueError("Invalid DES-CBC data length.")
        previous, data = data[:8], data[8:]
        keys.reverse()
        result = bytearray()
    else:
        previous = secrets.token_bytes(8)
        result = bytearray(previous)
        padding = 8 - len(data) % 8
        data += bytes([padding]) * padding

    for offset in range(0, len(data), 8):
        block = data[offset:offset + 8]
        value = int.from_bytes(block, "big")
        if not decrypt:
            value ^= int.from_bytes(previous, "big")
        value = des_block(value, keys, trace if offset == 0 else None)
        if decrypt:
            value ^= int.from_bytes(previous, "big")
        output = value.to_bytes(8, "big")
        result.extend(output)
        previous = block if decrypt else output
        if progress is not None and offset % 4096 == 0:
            progress((offset + 8) / len(data))

    if decrypt:
        padding = result[-1]
        if not 1 <= padding <= 8 or result[-padding:] != bytes([padding]) * padding:
            raise ValueError("Invalid DES padding. Check the key and ciphertext.")
        del result[-padding:]
    return bytes(result)
