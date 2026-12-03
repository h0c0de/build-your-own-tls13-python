"""Jadwal kunci TLS 1.3 (RFC 8446 Bagian 7.1) dari nol — build 50
seri build-your-own-x, di atas HKDF build 40 (di-vendor).

Struktur jadwalnya adalah rantai Extract yang diselingi
Derive-Secret:

    0                  PSK -> Early Secret -> (binder dsb.)
    |                       | "derived" atas hash kosong
    v                       v
    0                  DHE -> Handshake Secret -> c/s hs traffic
    |                       | "derived" atas hash kosong
    v                       v
    0                       -> Master Secret -> c/s ap traffic,
                                                exp master,
                                                res master

Dua primitif membangun semuanya:
    perluas_label  HKDF-Expand dengan struktur HkdfLabel
                   (panjang || "tls13 "+label || konteks)
    turunkan_rahasia  perluas_label dengan konteks = hash
                   transkrip — inilah yang mengikat setiap rahasia
                   ke pesan-pesan yang benar-benar dipertukarkan.

Lingkup: jadwal kunci saja (bukan protokol TLS, bukan AEAD).
Kunci trafik dihasilkan dari rahasia trafik dengan label
"key"/"iv" seperti pemakaian nyata.
"""

import hashlib
import struct

import kdfku

__all__ = ["GalatTLS", "Transkrip", "perluas_label",
           "turunkan_rahasia", "JadwalKunci"]

_UKURAN = {"sha256": 32, "sha384": 48}


class GalatTLS(ValueError):
    """Pemakaian jadwal di luar urutan/strukturnya."""


def _ukuran(nama_hash):
    if nama_hash not in _UKURAN:
        raise GalatTLS(f"hash jadwal harus sha256/sha384: {nama_hash}")
    return _UKURAN[nama_hash]


def _hash(nama, data):
    return hashlib.new(nama, data).digest()


class Transkrip:
    """Hash berjalan atas pesan handshake (tanpa header rekaman)."""

    def __init__(self, nama_hash="sha256"):
        _ukuran(nama_hash)
        self._nama = nama_hash
        self._h = hashlib.new(nama_hash)

    def tambah(self, pesan):
        self._h.update(bytes(pesan))
        return self

    def nilai(self):
        return self._h.copy().digest()


def perluas_label(rahasia, label, konteks, panjang, nama_hash="sha256"):
    """HKDF-Expand-Label (RFC 8446 Bagian 7.1)."""
    if isinstance(label, str):
        label = label.encode()
    if label.startswith(b"tls13 "):
        raise GalatTLS("label diberikan tanpa awalan 'tls13 '")
    penuh = b"tls13 " + label
    info = (struct.pack(">H", panjang)
            + bytes((len(penuh),)) + penuh
            + bytes((len(konteks),)) + bytes(konteks))
    return kdfku.hkdf_expand(rahasia, info, panjang, nama_hash)


def turunkan_rahasia(rahasia, label, hash_transkrip,
                     nama_hash="sha256"):
    """Derive-Secret: perluas_label sepanjang hash, konteksnya
    hash transkrip saat ini."""
    return perluas_label(rahasia, label, hash_transkrip,
                         _ukuran(nama_hash), nama_hash)


def kunci_trafik(rahasia_trafik, panjang_kunci=16, panjang_iv=12,
                 nama_hash="sha256"):
    """-> (key, iv) dari satu rahasia trafik."""
    kunci = perluas_label(rahasia_trafik, "key", b"", panjang_kunci,
                          nama_hash)
    iv = perluas_label(rahasia_trafik, "iv", b"", panjang_iv,
                       nama_hash)
    return kunci, iv


def kunci_finished(rahasia_trafik, nama_hash="sha256"):
    return perluas_label(rahasia_trafik, "finished", b"",
                         _ukuran(nama_hash), nama_hash)


def data_verifikasi(rahasia_trafik, hash_transkrip,
                    nama_hash="sha256"):
    """verify_data pesan Finished = HMAC(kunci_finished, transkrip)."""
    return kdfku.hmac_digest(
        kunci_finished(rahasia_trafik, nama_hash), hash_transkrip,
        nama_hash)


class JadwalKunci:
    """Satu sisi handshake: beri PSK/DHE dan hash transkrip pada
    tahapnya, baca rahasia yang jatuh tempo."""

    def __init__(self, nama_hash="sha256"):
        self._nama = nama_hash
        self._n = _ukuran(nama_hash)
        self.early = None
        self.handshake = None
        self.master = None
        self._turunan_hs = None

    def _nol(self):
        return b"\0" * self._n

    def mulai(self, psk=None, dhe=None):
        """Hitung Early dan Handshake Secret dari PSK (atau nol)
        dan DHE (atau nol)."""
        nol = self._nol()
        self.early = kdfku.hkdf_extract(nol, psk or nol, self._nama)
        turunan = turunkan_rahasia(
            self.early, "derived", _hash(self._nama, b""), self._nama)
        self.handshake = kdfku.hkdf_extract(
            turunan, dhe or nol, self._nama)
        self._turunan_hs = turunkan_rahasia(
            self.handshake, "derived", _hash(self._nama, b""),
            self._nama)
        return self

    def rahasia_handshake(self, hash_ch_sh):
        """-> (client, server) handshake traffic secrets."""
        if self.handshake is None:
            raise GalatTLS("panggil mulai() dulu")
        return (
            turunkan_rahasia(self.handshake, "c hs traffic",
                             hash_ch_sh, self._nama),
            turunkan_rahasia(self.handshake, "s hs traffic",
                             hash_ch_sh, self._nama))

    def buka_master(self):
        if self.handshake is None:
            raise GalatTLS("panggil mulai() dulu")
        self.master = kdfku.hkdf_extract(
            self._turunan_hs, self._nol(), self._nama)
        return self.master

    def rahasia_aplikasi(self, hash_ch_sfin):
        """-> (client, server, exporter) dari transkrip s.d.
        Finished server."""
        if self.master is None:
            self.buka_master()
        return (
            turunkan_rahasia(self.master, "c ap traffic",
                             hash_ch_sfin, self._nama),
            turunkan_rahasia(self.master, "s ap traffic",
                             hash_ch_sfin, self._nama),
            turunkan_rahasia(self.master, "exp master",
                             hash_ch_sfin, self._nama))

    def rahasia_resumsi(self, hash_ch_cfin):
        """resumption master secret dari transkrip s.d. Finished
        klien."""
        if self.master is None:
            self.buka_master()
        return turunkan_rahasia(self.master, "res master",
                                hash_ch_cfin, self._nama)
