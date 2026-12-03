# Rencana — Build 50: Jadwal Kunci TLS 1.3 (RFC 8446/8448)

Seri build-your-own-x, build ke-50. Panduan = RFC 8446 Bagian 7.1
(jadwal kunci) dan RFC 8448 Bagian 3 (jejak handshake 1-RTT
lengkap dengan semua nilai antara). Di atas HKDF build 40
(di-vendor): HKDF-Expand-Label berawalan "tls13 ", Derive-Secret
yang terikat hash transkrip, dan rantai
Early -> Handshake -> Master Secret.

## Irisan

1. **Primitif label** — perluas_label dan turunkan_rahasia;
   langkah-langkah awal jejak (early, derived, handshake)
   byte-exact.
2. **Jadwal penuh atas jejak** — transkrip dihitung dari byte
   pesan RFC sendiri; rahasia lalu lintas handshake + aplikasi,
   kunci/IV, finished, exp & res master — semua byte-exact.
3. **Sifat & penolakan** — pemisahan rahasia (transkrip beda ->
   rahasia beda), PSK mengikat early secret, label asing ditolak
   strukturnya; jadwal SHA-384 konsisten internal.

## Pagar selesai

- [x] Irisan 1 lulus uji
- [x] Irisan 2 lulus uji
- [x] Irisan 3 lulus uji
- [x] README + CATATAN lengkap
- [x] Total 31 cek (6+14+11), semua lulus
