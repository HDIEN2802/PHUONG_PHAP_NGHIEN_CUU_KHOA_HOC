"""BIP-340 on secp256k1, for functional tests only (not constant-time)."""

import hashlib

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def tagged_hash(tag, message):
    digest = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(digest + digest + message).digest()


def encode_int(value):
    return value.to_bytes(32, "big")


def decode_int(value):
    return int.from_bytes(value, "big")


def point_add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    x, y = left
    u, v = right
    if x == u and (y + v) % P == 0:
        return None
    if left == right:
        slope = (3 * x * x * pow(2 * y, -1, P)) % P
    else:
        slope = ((v - y) * pow(u - x, -1, P)) % P
    rx = (slope * slope - x - u) % P
    return rx, (slope * (x - rx) - y) % P


def point_mul(scalar, point):
    result = None
    while scalar:
        if scalar & 1:
            result = point_add(result, point)
        point = point_add(point, point)
        scalar >>= 1
    return result


def lift_x(x):
    if not 0 <= x < P:
        return None
    c = (x**3 + 7) % P
    y = pow(c, (P + 1) // 4, P)
    if y * y % P != c:
        return None
    return x, y if y % 2 == 0 else P - y


def sign(secret_key, message, aux_rand):
    if len(secret_key) != 32 or len(aux_rand) != 32:
        raise ValueError("Expected 32-byte secret key and aux_rand")
    d0 = decode_int(secret_key)
    if not 1 <= d0 < N:
        raise ValueError("Secret scalar out of range")
    px, py = point_mul(d0, G)
    d = d0 if py % 2 == 0 else N - d0
    mask = tagged_hash("BIP0340/aux", aux_rand)
    t = bytes(a ^ b for a, b in zip(encode_int(d), mask))
    public_key = encode_int(px)
    k0 = decode_int(tagged_hash("BIP0340/nonce", t + public_key + message)) % N
    if k0 == 0:
        raise ValueError("Nonce scalar is zero")
    rx, ry = point_mul(k0, G)
    k = k0 if ry % 2 == 0 else N - k0
    e = decode_int(tagged_hash("BIP0340/challenge",
                               encode_int(rx) + public_key + message)) % N
    return public_key, encode_int(rx) + encode_int((k + e * d) % N)


def verify(public_key, message, signature):
    if len(public_key) != 32 or len(signature) != 64:
        return False
    point = lift_x(decode_int(public_key))
    r = decode_int(signature[:32])
    s = decode_int(signature[32:])
    if point is None or r >= P or s >= N:
        return False
    e = decode_int(tagged_hash("BIP0340/challenge",
                               signature[:32] + public_key + message)) % N
    result = point_add(point_mul(s, G), point_mul((-e) % N, point))
    return result is not None and result[1] % 2 == 0 and result[0] == r
