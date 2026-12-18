# AdminAudit v1.0.0 (Paper 1.21.10 / Java 21)

Plugin audit admin ringan & transparan untuk mengirim log perintah admin/console/RCON ke **Discord Webhook** tanpa pernah menyentuh chat pemain, private message (`/msg`, `/w`, `/tell`, `/r`), password, maupun alamat IP.

## Fitur Utama
- **Tanpa Chat/PM/IP:** tidak mendaftarkan `AsyncChatEvent` dan memakai `HARD_DENY` + `ALLOWLIST` ketat (bahkan untuk OP & Console).
- **Anti-Bypass Namespace & Execute:** `minecraft:gamemode` tetap tertangkap, `/execute ... run msg ...` disamarkan otomatis.
- **Anti-Bocor Base Rahasia:** `redact-coordinates: true` mengganti angka koordinat `X Y Z` pada `/tp`, `/fill`, `/setblock`, dll. menjadi `[XYZ]`.
- **Anti-Silent-Disable:** sengaja tanpa command in-game; mengirim notifikasi `STATUS` saat aktif (lengkap dengan **SHA-256 16 hex pertama JAR**) dan saat dimatikan.
- **Ringan untuk Server 4 GB RAM:** 0 dependency eksternal (murni `java.net.http.HttpClient` bawaan JDK 21), antrean terbatas `512` item non-blocking, batching 1 POST per 4 detik (maks 15 baris / 1850 karakter), patuh rate-limit HTTP `429`, dan `"allowed_mentions": {"parse": []}` agar anti spam `@everyone`.

## Cara Build `.jar`
### Opsi 1 — Otomatis lewat GitHub (sekalian transparansi untuk pemain!)
1. Buat repository **Public** di GitHub, upload seluruh isi zip ini.
2. Buka tab **Actions** → workflow **Build AdminAudit JAR** berjalan otomatis.
3. Unduh file `AdminAudit-1.0.0.jar` dari bagian **Artifacts**, masukkan ke folder `plugins/` server.
4. Pemain bisa memeriksa kode sumber dan mencocokkan **SHA256** yang dikirim ke `#audit-admin` setiap server menyala!

### Opsi 2 — Lokal (butuh JDK 21 + Maven)
```bash
mvn -B package
```
Hasil: `target/AdminAudit-1.0.0.jar`.

## Saran Setup Agar Pemain Benar-Benar Percaya
1. Buat channel **`#audit-admin`** yang **read-only** untuk semua pemain.
2. Idealnya, minta **satu pemain netral/terpercaya** memegang server Discord/webhook khusus audit (sehingga admin Minecraft tidak bisa menghapus pesan log di Discord).
3. Isi `webhook-url` di `plugins/AdminAudit/config.yml` lalu restart server.
4. Tetap aktifkan **CoreProtect** untuk inspeksi blok/chest/item dan cabut `OP` permanen bila menggunakan LuckPerms.
