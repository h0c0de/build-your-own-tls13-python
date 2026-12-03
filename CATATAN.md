# Catatan — Build 50: Jadwal Kunci TLS 1.3

## Konsep inti

- **Jadwal ini adalah mesin pemisah konteks.** Setiap rahasia
  diturunkan dengan label berbeda DAN hash transkrip berbeda,
  jadi membocorkan satu rahasia tidak membuka yang lain, dan
  rahasia tidak dapat dipindah ke handshake lain — transkrip
  adalah garam yang selalu berubah.
- **Dua "derived" yang tampak sia-sia adalah engselnya.** Di
  antara Early->Handshake dan Handshake->Master ada
  Derive-Secret atas hash KOSONG: ia memutus rantai Extract
  supaya setiap tingkat dapat dicampur masukan baru (DHE, lalu
  nol) tanpa mengikat tingkat sebelumnya.
- **HkdfLabel membawa panjang keluaran di dalamnya** — dua
  pemanggilan dengan panjang berbeda tidak pernah berbagi awalan
  aliran HKDF yang sama; dan awalan tetap "tls13 " memastikan
  tidak ada protokol lain yang dapat menabrak ruang label ini.
- **Finished bukan rahasia baru:** verify_data hanyalah HMAC
  dengan kunci yang diturunkan dari rahasia trafik atas transkrip
  saat itu — membuktikan pemegang rahasia melihat pesan yang sama.

## Temuan

- Format jejak RFC 8448 membedakan label keluaran per jenis
  langkah: langkah *extract* mencetak "secret", langkah *derive*
  mencetak "expanded" — ekstraktor yang menyamaratakan keduanya
  diam-diam mengambil nilai langkah berikutnya (tertangkap saat
  nilai c hs traffic "lolos" ke nilai yang salah: pelajaran
  berulang seri ini, teks sumber selalu menang atas ingatan).
- Jejak membuktikan hal yang tidak terlihat dari RFC 8446 saja:
  verify_data server dihitung atas transkrip yang BERHENTI di
  CertificateVerify (Finished-nya sendiri belum masuk), sedangkan
  res master menunggu Finished klien — urutan transkrip adalah
  bagian dari spesifikasinya, bukan detail implementasi.
- Seluruh handshake 1-RTT Bagian 3 hanya memakai SHA-256 dan
  32 byte per rahasia; mengganti hash ke SHA-384 mengubah semua
  panjang menjadi 48 secara seragam — jadwal ini benar-benar
  satu algoritma yang diparameterkan hash.

## Di luar lingkup

- Protokol TLS itu sendiri (rekaman, AEAD, negosiasi) — build
  ini hanya jadwal kuncinya, sesuai janji awal.
- 0-RTT dan PSK eksternal/resumption penuh (jejak Bagian 4):
  jalur PSK di `mulai()` mengikuti struktur yang sama, tetapi
  hanya jalur DHE murni yang diverifikasi byte-exact di sini.
- Binder keys dan early traffic secret — satu label lagi dari
  early secret; strukturnya identik dengan primitif yang ada.
