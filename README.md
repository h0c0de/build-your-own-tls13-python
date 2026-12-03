# Build Your Own TLS 1.3 Key Schedule (RFC 8446/8448)

Jadwal kunci TLS 1.3 dari nol dengan Python, di atas HKDF
build 40 seri ini: HKDF-Expand-Label berawalan "tls13 ",
Derive-Secret yang terikat hash transkrip, dan rantai lengkap
Early -> Handshake -> Master Secret beserta kunci trafik,
kunci Finished, dan verify_data.

Bagian dari seri *build-your-own-x* (build ke-50).

## Isi

- `tls13ku.py` — implementasinya: `perluas_label`,
  `turunkan_rahasia`, `Transkrip`, `JadwalKunci`.
- `kdfku.py` — HKDF warisan build 40, di-vendor utuh.
- `uji_bersama.py` — nilai terlacak RFC 8448 Bagian 3.
- `uji_irisan1.py` — primitif label + langkah awal jejak.
- `uji_irisan2.py` — seluruh jejak byte-exact ujung ke ujung.
- `uji_irisan3.py` — sifat pemisahan + SHA-384.
- `CATATAN.md` — konsep inti dan temuan.
- `RENCANA.md` — rencana irisan dan pagar selesai.

## Bukti

- **31 cek, semua lulus** — termasuk reproduksi **seluruh jejak
  RFC 8448 Bagian 3**: setiap rahasia (early, handshake, master,
  trafik handshake/aplikasi, exporter, resumption), kunci dan IV
  AES-128, dan kedua verify_data Finished — dengan hash transkrip
  yang dihitung dari byte pesan RFC itu sendiri, bukan disalin.

## Menjalankan uji

```
python3 uji_irisan1.py
python3 uji_irisan2.py
python3 uji_irisan3.py
```

## Contoh pakai

```
from tls13ku import JadwalKunci, Transkrip

j = JadwalKunci("sha256").mulai(dhe=rahasia_bersama_x25519)
t = Transkrip("sha256")
t.tambah(client_hello).tambah(server_hello)
c_hs, s_hs = j.rahasia_handshake(t.nilai())
```

Lingkup: jadwal kunci saja — bukan implementasi TLS. Jangan
memakai kode belajar ini untuk lalu lintas nyata.
