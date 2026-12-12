"""Ed25519 keys and self-certifying MeshName names.

Pure Python, standard library only, following RFC 8032.  This is a
simulation-scale prototype: the implementation is written for transparency
and correctness against the RFC test vectors, not for side-channel
resistance or production performance.  A production version would use
audited native cryptography.

A mesh name is self-certifying::

    name = "m" + base32_lower_nopad(SHA-256(public_key)) + ".mesh"

The base32 portion is 52 characters (256 bits at 5 bits per character),
so a full mesh name is 58 characters long.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import dataclass

__all__ = [
    "KeyPair",
    "generate_keypair",
    "sign",
    "verify",
    "mesh_name",
    "short_name",
]

# ---------------------------------------------------------------------------
# Ed25519 curve parameters (RFC 8032, section 5.1)
# ---------------------------------------------------------------------------

_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    """Recover the (even) x coordinate for a given y on the curve."""
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if (x * x - xx) % _Q != 0:
        raise ValueError("point is not on the curve")
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = _xrecover(_BY)

# Points are held in extended twisted-Edwards coordinates (X, Y, Z, T)
# with x = X/Z, y = Y/Z and T = XY/Z.  This avoids a modular inversion
# per addition, which keeps pure-Python signing/verification usable for
# simulation-scale networks (hundreds of nodes).
_Point = tuple  # tuple[int, int, int, int]

_IDENTITY: _Point = (0, 1, 1, 0)
_BASE: _Point = (_BX, _BY, 1, (_BX * _BY) % _Q)


def _point_add(p: _Point, q: _Point) -> _Point:
    """Add two points (a = -1 twisted Edwards formulas, Hisil et al.)."""
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _Q
    b = ((y1 + x1) * (y2 + x2)) % _Q
    c = (2 * _D * t1 * t2) % _Q
    d = (2 * z1 * z2) % _Q
    e = (b - a) % _Q
    f = (d - c) % _Q
    g = (d + c) % _Q
    h = (b + a) % _Q
    return ((e * f) % _Q, (g * h) % _Q, (f * g) % _Q, (e * h) % _Q)


def _point_double(p: _Point) -> _Point:
    x1, y1, z1, _t1 = p
    a = (x1 * x1) % _Q
    b = (y1 * y1) % _Q
    c = (2 * z1 * z1) % _Q
    d = (-a) % _Q
    e = ((x1 + y1) * (x1 + y1) - a - b) % _Q
    g = (d + b) % _Q
    f = (g - c) % _Q
    h = (d - b) % _Q
    return ((e * f) % _Q, (g * h) % _Q, (f * g) % _Q, (e * h) % _Q)


def _scalarmult(p: _Point, e: int) -> _Point:
    """Return [e]p via double-and-add.  Not constant-time (see module doc)."""
    if e < 0:
        raise ValueError("scalar must be non-negative")
    result = _IDENTITY
    addend = p
    while e:
        if e & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        e >>= 1
    return result


def _encode_point(p: _Point) -> bytes:
    x, y, z, _t = p
    zinv = pow(z, _Q - 2, _Q)
    ax = (x * zinv) % _Q
    ay = (y * zinv) % _Q
    bits = ay | ((ax & 1) << 255)
    return bits.to_bytes(32, "little")


def _decode_point(data: bytes) -> _Point:
    """Decode a 32-byte compressed point, raising ValueError if invalid."""
    if len(data) != 32:
        raise ValueError("encoded point must be 32 bytes")
    bits = int.from_bytes(data, "little")
    sign = bits >> 255
    y = bits & ((1 << 255) - 1)
    if y >= _Q:
        raise ValueError("y coordinate out of range")
    x = _xrecover(y)
    if x == 0 and sign == 1:
        # RFC 8032: x = 0 with the sign bit set is not a valid encoding.
        raise ValueError("invalid sign bit for x = 0")
    if (x & 1) != sign:
        x = _Q - x
    return (x, y, 1, (x * y) % _Q)


def _points_equal(p: _Point, q: _Point) -> bool:
    """Compare affine coordinates without inverting (cross-multiply)."""
    x1, y1, z1, _t1 = p
    x2, y2, z2, _t2 = q
    return (
        (x1 * z2 - x2 * z1) % _Q == 0
        and (y1 * z2 - y2 * z1) % _Q == 0
    )


def _clamp(h: bytes) -> int:
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8  # clear lowest 3 bits, clear highest bit
    a |= 1 << 254  # set second-highest bit
    return a


def _hash_to_scalar(data: bytes) -> int:
    return int.from_bytes(hashlib.sha512(data).digest(), "little") % _L


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KeyPair:
    """An Ed25519 key pair.  ``seed`` is private; never publish it."""

    seed: bytes  # 32 bytes, private
    public: bytes  # 32 bytes

    def __post_init__(self) -> None:
        if not isinstance(self.seed, (bytes, bytearray)) or len(self.seed) != 32:
            raise ValueError("seed must be 32 bytes")
        if not isinstance(self.public, (bytes, bytearray)) or len(self.public) != 32:
            raise ValueError("public must be 32 bytes")
        # Normalise bytearray inputs to immutable bytes.
        object.__setattr__(self, "seed", bytes(self.seed))
        object.__setattr__(self, "public", bytes(self.public))


def generate_keypair(seed: bytes | None = None) -> KeyPair:
    """Create a key pair, deterministically from ``seed`` if given.

    With no seed, 32 random bytes are drawn from :mod:`secrets`.
    """
    if seed is None:
        seed = secrets.token_bytes(32)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    seed = bytes(seed)
    h = hashlib.sha512(seed).digest()
    a = _clamp(h)
    public = _encode_point(_scalarmult(_BASE, a))
    return KeyPair(seed=seed, public=public)


def sign(seed: bytes, message: bytes) -> bytes:
    """Sign ``message`` with the 32-byte ``seed``; return a 64-byte signature."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes")
    seed = bytes(seed)
    message = bytes(message)
    h = hashlib.sha512(seed).digest()
    a = _clamp(h)
    prefix = h[32:]
    public = _encode_point(_scalarmult(_BASE, a))
    r = _hash_to_scalar(prefix + message)
    r_encoded = _encode_point(_scalarmult(_BASE, r))
    k = _hash_to_scalar(r_encoded + public + message)
    s = (r + k * a) % _L
    return r_encoded + s.to_bytes(32, "little")


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """Return True iff ``signature`` is valid for ``message`` under ``public``.

    Never raises on malformed input; returns False instead.
    """
    try:
        if not isinstance(public, (bytes, bytearray)) or len(public) != 32:
            return False
        if not isinstance(message, (bytes, bytearray)):
            return False
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
            return False
        public = bytes(public)
        message = bytes(message)
        signature = bytes(signature)
        r_encoded = signature[:32]
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False
        a_point = _decode_point(public)
        r_point = _decode_point(r_encoded)
        k = _hash_to_scalar(r_encoded + public + message)
        # RFC 8032 cofactorless verification: [S]B == R + [k]A
        left = _scalarmult(_BASE, s)
        right = _point_add(r_point, _scalarmult(a_point, k))
        return _points_equal(left, right)
    except Exception:
        return False


def _base32_digest(public: bytes) -> str:
    if not isinstance(public, (bytes, bytearray)) or len(public) != 32:
        raise ValueError("public key must be 32 bytes")
    digest = hashlib.sha256(bytes(public)).digest()
    return base64.b32encode(digest).decode("ascii").rstrip("=").lower()


def mesh_name(public: bytes) -> str:
    """Return the self-certifying mesh name for a 32-byte public key.

    ``"m" + base32_lower_nopad(sha256(public)) + ".mesh"`` — the base32
    portion is 52 characters, so the full name is 58 characters.
    """
    return "m" + _base32_digest(public) + ".mesh"


def short_name(public: bytes) -> str:
    """Return a short display form: the first 12 base32 characters.

    This is a prefix of the base32 portion of :func:`mesh_name`
    (``mesh_name(public)[1:13]``).  It is for display only — it is not a
    resolvable name and must never be used to identify a key.
    """
    return _base32_digest(public)[:12]
