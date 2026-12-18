# AdminAudit v1.0.1 (Paper/Purpur 1.21.10 • Java 21)

> **Audit command admin yang transparan, dengan perhatian khusus pada privasi pemain.**

**AdminAudit** adalah plugin audit perintah admin, console, dan RCON untuk Minecraft. Log yang lolos filter dikirim ke Discord Webhook tanpa merekam chat pemain atau alamat IP.

---

## Fitur Utama

* **Tidak merekam chat/PM/kredensial:** command seperti `/msg`, `/tell`, `/w`, `/say`, `/tellraw`, `/title`, dan command autentikasi ditolak oleh hard-deny. Daftar ini tidak dapat ditimpa melalui konfigurasi. Alasan bebas pada command moderasi disamarkan, begitu pula argumen IP pada `/ban-ip` dan `/pardon-ip`.
* **Nested execute diperiksa:** setiap tahap `execute ... run` diperiksa. Jika target command bukan command yang diizinkan atau merupakan command berisi pesan bebas, bagian setelah `run` disamarkan.
* **Koordinat lebih terlindungi:** triplet koordinat biasa, selector `x=/y=/z=`, dan triplet koma yang digunakan antara lain oleh WorldEdit disamarkan saat `redact-coordinates: true`.
* **WorldEdit dipantau:** sintaks `//set`, `//replace`, `//paste`, `//copy`, `//undo`, dan command umum lainnya masuk daftar pantauan.
* **Anti-silent-disable:** plugin tidak mendaftarkan command in-game untuk mematikan audit. Pesan STATUS dikirim saat aktif dan shutdown.
* **Hash JAR penuh:** pesan startup menyertakan SHA-256 64 karakter agar file plugin lebih mudah diverifikasi.
* **Pengiriman asynchronous:** antrean dibatasi 512 item, batching maksimal 15 baris / 1850 karakter, backoff HTTP 429, dan `allowed_mentions` dinonaktifkan.
* **Shutdown lebih aman:** flush dijalankan pada worker yang sama dengan scheduler, dengan batas waktu; jika masih ada log tertunda, jumlahnya dicatat di console.
* **Tidak mencatat IP pemain** dan tidak mendaftarkan listener chat.

---

## Build

### GitHub Actions

Setiap push ke `main`, `master`, atau branch `fix/**`, serta setiap Pull Request menuju `main` / `master`, menjalankan:

```bash
mvn -B -ntp clean verify
```

Workflow menggunakan checkout commit yang benar-benar memicu build, bukan mengunduh branch `main` secara terpisah. Artifact JAR tersedia pada tab Actions jika build berhasil.

### Build Lokal (JDK 21 + Maven)

```bash
mvn -B clean verify
```

Hasil build: `target/AdminAudit-1.0.1.jar`.

---

## Konfigurasi

Edit `plugins/AdminAudit/config.yml`, masukkan URL webhook Discord, lalu restart server. Jangan membagikan URL webhook karena URL tersebut bertindak seperti kredensial.

`extra-audited-commands` menerima nama command tambahan. Hard-deny untuk chat, pesan bebas, dan kredensial selalu menang.

## Batasan yang Perlu Diketahui

* Plugin hanya mengaudit command yang terdaftar di allowlist; command dari plugin lain perlu ditambahkan melalui `extra-audited-commands`.
* Command nested yang tidak dikenal melalui `/execute` disamarkan, bukan dicatat mentah.
* Shutdown flush memiliki batas waktu. Jika Discord tidak tersedia atau rate-limit melampaui batas tersebut, sebagian log mungkin belum terkirim; jumlah yang tersisa akan diperingatkan di console.
* Audit melalui event command tidak dapat menjamin pencatatan setiap perubahan yang dilakukan plugin lain secara langsung melalui API. Untuk itu diperlukan listener/integrasi khusus per plugin.

