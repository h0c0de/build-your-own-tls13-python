"""Irisan 1: primitif label + tiga langkah pertama jejak
RFC 8448 Bagian 3 (early, derived, handshake) byte-exact."""
import hashlib

import kdfku
import tls13ku
from tls13ku import JadwalKunci, perluas_label, turunkan_rahasia
from uji_bersama import DHE, DERIVED1, EARLY, HANDSHAKE

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


# Early Secret = HKDF-Extract(0, 0) tanpa PSK.
j = JadwalKunci("sha256").mulai(dhe=DHE)
cek(j.early == EARLY, "early secret cocok jejak")
cek(j.early == kdfku.hkdf_extract(b"\0" * 32, b"\0" * 32, "sha256"),
    "early == extract(nol, nol) manual")

# Derived antara = Derive-Secret(early, "derived", Hash("")).
kosong = hashlib.sha256(b"").digest()
cek(turunkan_rahasia(j.early, "derived", kosong) == DERIVED1,
    "derived pertama cocok jejak")
cek(j.handshake == HANDSHAKE, "handshake secret cocok jejak")

# Struktur HkdfLabel untuk derived, persis byte info di jejak:
# 00 20 | 0d "tls13 derived" | 20 <sha256 kosong>.
info = (b"\x00\x20" + b"\x0d" + b"tls13 derived" + b"\x20" + kosong)
cek(kdfku.hkdf_expand(j.early, info, 32, "sha256") == DERIVED1,
    "struktur HkdfLabel manual == primitifku")

# Awalan ganda ditolak.
try:
    perluas_label(j.early, "tls13 derived", kosong, 32)
    cek(False, "label berawalan harus ditolak")
except tls13ku.GalatTLS:
    cek(True, "label 'tls13 ...' dari pemanggil ditolak")

print(f"IRISAN 1 LULUS: {lulus} cek")
