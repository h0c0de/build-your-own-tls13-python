"""Irisan 3: sifat jadwal — pemisahan oleh transkrip dan PSK,
urutan wajib, dan konsistensi internal SHA-384."""
import tls13ku
from tls13ku import GalatTLS, JadwalKunci, Transkrip

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


def transkrip(*pesan):
    t = Transkrip("sha256")
    for p in pesan:
        t.tambah(p)
    return t.nilai()


h1 = transkrip(b"CH-versi-a", b"SH")
h2 = transkrip(b"CH-versi-b", b"SH")
ja = JadwalKunci("sha256").mulai(dhe=b"\x01" * 32)
jb = JadwalKunci("sha256").mulai(dhe=b"\x01" * 32)
cek(ja.rahasia_handshake(h1)[0] != jb.rahasia_handshake(h2)[0],
    "transkrip beda -> rahasia handshake beda")
cek(ja.rahasia_handshake(h1) == jb.rahasia_handshake(h1),
    "masukan sama -> rahasia sama (deterministik)")

# PSK mengubah early dan seluruh rantai di bawahnya.
tanpa = JadwalKunci("sha256").mulai(dhe=b"\x01" * 32)
dengan = JadwalKunci("sha256").mulai(psk=b"psk-rahasia",
                                     dhe=b"\x01" * 32)
cek(tanpa.early != dengan.early, "PSK mengikat early secret")
cek(tanpa.handshake != dengan.handshake,
    "rantai sesudah early ikut berubah")

# DHE beda mengubah handshake tapi bukan early.
lain = JadwalKunci("sha256").mulai(dhe=b"\x02" * 32)
cek(lain.early == tanpa.early and lain.handshake != tanpa.handshake,
    "DHE hanya mengubah handshake ke bawah")

# Urutan dijaga.
segar = JadwalKunci("sha256")
try:
    segar.rahasia_handshake(h1)
    cek(False, "rahasia sebelum mulai() harus ditolak")
except GalatTLS:
    cek(True, "rahasia_handshake sebelum mulai() ditolak")

# SHA-384: konsisten internal (panjang 48, deterministik, dan
# rahasia aplikasi/resumsi terderivasi tanpa galat).
j48 = JadwalKunci("sha384").mulai(dhe=b"\x07" * 32)
cek(len(j48.early) == len(j48.handshake) == 48,
    "SHA-384: early+handshake 48 byte")
c48, s48 = j48.rahasia_handshake(transkrip(b"x"))
cek(len(c48) == 48 and c48 != s48, "SHA-384: hs traffic terpisah")
cap, sap, exp = j48.rahasia_aplikasi(transkrip(b"x", b"y"))
cek(len({cap, sap, exp}) == 3, "SHA-384: tiga rahasia aplikasi beda")
cek(len(j48.rahasia_resumsi(transkrip(b"x", b"y", b"z"))) == 48,
    "SHA-384: res master 48 byte")
try:
    JadwalKunci("sha1")
    cek(False, "hash di luar jadwal harus ditolak")
except GalatTLS:
    cek(True, "sha1 ditolak dari jadwal")

print(f"IRISAN 3 LULUS: {lulus} cek")
