"""kdfku — tiga fungsi penurun kunci dari nol:
PBKDF2 (RFC 8018/6070), HKDF (RFC 5869), scrypt (RFC 7914).

HMAC dibangun dari primitif hash hashlib dengan tangan;
Salsa20/8 di dalam scrypt ditulis dari definisinya.
Sisanya murni aritmetika dan XOR.

PENDIDIKAN SEMATA — jangan pakai untuk kata sandi
sungguhan; pustaka terawat jauh lebih cepat dan teruji.
"""

import hashlib
import struct

_UKURAN_BLOK = {"sha1": 64, "sha224": 64, "sha256": 64,
                "sha384": 128, "sha512": 128, "md5": 64}


class GalatKDF(Exception):
    pass


def _baru(nama, data=b""):
    return hashlib.new(nama, data)


# ------------------------------------------------------------------
# HMAC (RFC 2104)

def hmac_digest(kunci, pesan, nama_hash="sha256"):
    blok = _UKURAN_BLOK[nama_hash]
    if len(kunci) > blok:
        kunci = _baru(nama_hash, kunci).digest()
    kunci = kunci.ljust(blok, b"\x00")
    ipad = bytes(b ^ 0x36 for b in kunci)
    opad = bytes(b ^ 0x5C for b in kunci)
    dalam = _baru(nama_hash, ipad + pesan).digest()
    return _baru(nama_hash, opad + dalam).digest()


# ------------------------------------------------------------------
# PBKDF2 (RFC 8018)

def _f_panggil(sandi, garam, iterasi, indeks, nama_hash):
    u = hmac_digest(sandi, garam + struct.pack(">I", indeks),
                    nama_hash)
    hasil = bytearray(u)
    for _ in range(iterasi - 1):
        u = hmac_digest(sandi, u, nama_hash)
        for i in range(len(hasil)):
            hasil[i] ^= u[i]
    return bytes(hasil)


def pbkdf2(sandi, garam, iterasi, panjang, nama_hash="sha256"):
    if iterasi < 1:
        raise GalatKDF("iterasi minimal 1")
    hlen = _baru(nama_hash).digest_size
    if panjang > (2 ** 32 - 1) * hlen:
        raise GalatKDF("panjang turunan terlalu besar")
    keluar = b""
    indeks = 1
    while len(keluar) < panjang:
        keluar += _f_panggil(sandi, garam, iterasi, indeks,
                             nama_hash)
        indeks += 1
    return keluar[:panjang]


# ------------------------------------------------------------------
# HKDF (RFC 5869)

def hkdf_extract(garam, ikm, nama_hash="sha256"):
    hlen = _baru(nama_hash).digest_size
    if not garam:
        garam = bytes(hlen)
    return hmac_digest(garam, ikm, nama_hash)


def hkdf_expand(prk, info, panjang, nama_hash="sha256"):
    hlen = _baru(nama_hash).digest_size
    if panjang > 255 * hlen:
        raise GalatKDF("panjang HKDF melewati 255 blok")
    keluar = b""
    t = b""
    penghitung = 1
    while len(keluar) < panjang:
        t = hmac_digest(prk, t + info + bytes([penghitung]),
                        nama_hash)
        keluar += t
        penghitung += 1
    return keluar[:panjang]


def hkdf(ikm, garam, info, panjang, nama_hash="sha256"):
    return hkdf_expand(hkdf_extract(garam, ikm, nama_hash),
                       info, panjang, nama_hash)


# ------------------------------------------------------------------
# scrypt (RFC 7914): Salsa20/8 + BlockMix + ROMix

def _rotl(x, b):
    return ((x << b) | (x >> (32 - b))) & 0xFFFFFFFF


def _quarter_round(x, a, b, c, d):
    x[b] ^= _rotl((x[a] + x[d]) & 0xFFFFFFFF, 7)
    x[c] ^= _rotl((x[b] + x[a]) & 0xFFFFFFFF, 9)
    x[d] ^= _rotl((x[c] + x[b]) & 0xFFFFFFFF, 13)
    x[a] ^= _rotl((x[d] + x[c]) & 0xFFFFFFFF, 18)


def salsa20_8(blok64):
    """Inti Salsa20/8: 64 byte -> 64 byte (4 ronde ganda)."""
    x = list(struct.unpack("<16I", blok64))
    awal = x[:]
    for _ in range(4):
        _quarter_round(x, 0, 4, 8, 12)
        _quarter_round(x, 5, 9, 13, 1)
        _quarter_round(x, 10, 14, 2, 6)
        _quarter_round(x, 15, 3, 7, 11)
        _quarter_round(x, 0, 1, 2, 3)
        _quarter_round(x, 5, 6, 7, 4)
        _quarter_round(x, 10, 11, 8, 9)
        _quarter_round(x, 15, 12, 13, 14)
    return struct.pack("<16I",
                       *((a + b) & 0xFFFFFFFF
                         for a, b in zip(x, awal)))


def _block_mix(b, r):
    x = b[-64:]
    blok_list = [b[i * 64:(i + 1) * 64] for i in range(2 * r)]
    hasil = []
    for blok in blok_list:
        x = salsa20_8(bytes(a ^ c for a, c in
                            zip(x, blok)))
        hasil.append(x)
    return b"".join(hasil[0::2] + hasil[1::2])


def _integerify(b):
    return struct.unpack("<Q", b[-64:-56])[0]


def _romix(b, n, r):
    x = b
    v = []
    for _ in range(n):
        v.append(x)
        x = _block_mix(x, r)
    for _ in range(n):
        j = _integerify(x) & (n - 1)
        x = _block_mix(bytes(a ^ c for a, c in zip(x, v[j])), r)
    return x


def scrypt(sandi, garam, n, r, p, panjang):
    if n < 2 or n & (n - 1):
        raise GalatKDF("N harus pangkat dua > 1")
    b = pbkdf2(sandi, garam, 1, p * 128 * r, "sha256")
    potongan = []
    for i in range(p):
        potongan.append(_romix(b[i * 128 * r:(i + 1) * 128 * r],
                               n, r))
    return pbkdf2(sandi, b"".join(potongan), 1, panjang,
                  "sha256")
