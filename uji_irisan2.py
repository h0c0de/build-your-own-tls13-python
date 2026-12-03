"""Irisan 2: jadwal penuh atas jejak RFC 8448 Bagian 3 — semua
rahasia, kunci, IV, dan verify_data byte-exact, dengan transkrip
yang dihitung dari byte pesan RFC itu sendiri."""
from tls13ku import (JadwalKunci, Transkrip, data_verifikasi,
                     kunci_trafik)
from uji_bersama import (C_AP, C_AP_IV, C_AP_KEY, C_HS, CERT, CH, CV,
                         DHE, DERIVED2, EE, EXP, FIN_C, FIN_S, MASTER,
                         RES, S_AP, S_AP_IV, S_AP_KEY, S_HS, S_HS_IV,
                         S_HS_KEY, SH, VD_C, VD_S)

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


j = JadwalKunci("sha256").mulai(dhe=DHE)
t = Transkrip("sha256")
t.tambah(CH).tambah(SH)
c_hs, s_hs = j.rahasia_handshake(t.nilai())
cek(c_hs == C_HS, "c hs traffic cocok")
cek(s_hs == S_HS, "s hs traffic cocok")

kunci, iv = kunci_trafik(s_hs)
cek((kunci, iv) == (S_HS_KEY, S_HS_IV), "kunci+IV handshake server")

# verify_data server dihitung atas transkrip CH..CV.
t.tambah(EE).tambah(CERT).tambah(CV)
cek(data_verifikasi(s_hs, t.nilai()) == VD_S,
    "verify_data server cocok")
cek(FIN_S[4:] == VD_S, "Finished server membawa verify_data itu")

t.tambah(FIN_S)
j.buka_master()
cek(j.master == MASTER, "master secret cocok")
c_ap, s_ap, exp = j.rahasia_aplikasi(t.nilai())
cek(c_ap == C_AP, "c ap traffic cocok")
cek(s_ap == S_AP, "s ap traffic cocok")
cek(exp == EXP, "exp master cocok")
cek(kunci_trafik(s_ap) == (S_AP_KEY, S_AP_IV),
    "kunci+IV aplikasi server")
cek(kunci_trafik(c_ap) == (C_AP_KEY, C_AP_IV),
    "kunci+IV aplikasi klien")

# Finished klien atas transkrip yang sama + FIN_S, lalu res master
# atas transkrip lengkap termasuk FIN_C.
cek(data_verifikasi(c_hs, t.nilai()) == VD_C,
    "verify_data klien cocok")
cek(FIN_C[4:] == VD_C, "Finished klien membawa verify_data itu")
t.tambah(FIN_C)
cek(j.rahasia_resumsi(t.nilai()) == RES, "res master cocok")

print(f"IRISAN 2 LULUS: {lulus} cek")
