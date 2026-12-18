# AdminAudit v1.0.0 (Paper/Purpur 1.21.10 • Java 21)

> **"Katanya nggak pakai creative/give, tapi kok base orang lain tiba-tiba rata? Katanya 'cuma nyalain server', tapi kok hash plugin-nya beda?"**

**AdminAudit** adalah plugin audit perintah admin, console, dan RCON untuk Minecraft yang dirancang buat satu masalah klasik: **trust issue** antara pemain, admin, dan pihak yang "modalin" atau pegang akses panel server. Semua log sensitif dikirim ke **Discord Webhook** secara ringan—tanpa menyentuh chat publik, private message (`/msg`, `/w`, `/tell`, `/r`), password, maupun IP pemain.

---

## Kenapa Ini Relate Buat Pemain & "Yang Modalin" Server?

* **Buat pemain yang trauma kena admin nakal:** Nggak ada lagi drama *trust me bro* pas ada yang tiba-tiba punya item aneh atau *rollback* sepihak. Perintah berisiko kelihatan jejaknya.
* **Buat yang modalin patungan hosting:** Kamu bayar server, tapi belum tentu kamu pegang kendali penuh kalau ada co-owner atau admin lain. Minimal ada alarm kalau server dinyalakan/dimatikan dan file plugin-nya diutak-atik.
* **Buat admin yang memang jujur:** Justru paling diuntungkan. Kalau memang bersih, log terbuka bikin reputasi aman dan nggak gampang dituduh tiap ada *raid*.
* **Tetap jaga privasi:** Transparan soal *abuse*, bukan ngintip obrolan pribadi atau bocorin koordinat base rahasia.

---

## Fitur Utama

* **Zero Spyware (Tanpa Chat/PM/IP):** Tidak mendaftarkan `AsyncChatEvent` dan memakai kombinasi `HARD_DENY` + `ALLOWLIST` ketat—bahkan untuk OP maupun Console.
* **Anti-Bypass Namespace & Execute:** Variasi seperti `minecraft:gamemode` tetap terjaring, dan rantai `/execute ... run msg ...` disamarkan otomatis.
* **Anti-Bocor Base Rahasia:** Dengan `redact-coordinates: true`, angka koordinat `X Y Z` pada `/tp`, `/fill`, `/setblock`, dan sejenisnya diubah menjadi `[XYZ]`.
* **Anti-Silent-Disable:** Sengaja **tidak** punya command in-game untuk mematikan/mengelabui audit; mengirim pesan `STATUS` saat aktif (memuat **16 hex pertama SHA-256 JAR**) dan saat *shutdown*.
* **Enteng di RAM & Disk:** Tanpa dependency eksternal (memakai `java.net.http.HttpClient` bawaan JDK 21), antrean memori terbatas `512` item *non-blocking*, batching 1 POST per 4 detik (maks. 15 baris / 1850 karakter), patuh rate-limit HTTP `429`, dan `"allowed_mentions": {"parse": []}` agar bebas spam `@everyone`.

---

## Cara Build `.jar` (Biar Bisa Diaudit Bareng)

### Opsi 1 — Otomatis lewat GitHub Actions (Paling Disarankan)

1. Buat repository **Public** di GitHub dan unggah seluruh isi paket sumber ke branch utama (`main`).
2. Pastikan workflow `.github/workflows/build.yml` aktif (jika memakai alur unduh arsip/build yang sudah kamu pakai di repo), lalu buka tab **Actions** dan tunggu **Build AdminAudit JAR** selesai.
3. Unduh artifact **`AdminAudit-jar`**, ekstrak, lalu masukkan **`AdminAudit-1.0.0.jar`** ke folder `plugins/`.
4. Bagikan link repo ke pemain/donatur supaya siapa pun bisa cek kode sumber dan mencocokkan **SHA-256** yang muncul di pesan `STATUS` setiap server *boot*.

### Opsi 2 — Build Lokal (JDK 21 + Maven)

```bash
mvn -B package
