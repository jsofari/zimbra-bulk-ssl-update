# Zimbra SSL Bulk Updater

Script Go interaktif (TUI) untuk update SSL certificate ke banyak server Zimbra sekaligus.

## Fitur

- **TUI Interaktif** — navigasi dengan keyboard, live log berwarna
- **Input domain** — domain menyesuaikan otomatis di semua server
- **Pilih cert & key** — bisa pakai cert/key sendiri (tidak harus Let's Encrypt)
- **Validasi cert** — cek cert valid, key match, domain match, expiry — SEBELUM SSH
- **Auto detect privilege** — cek apakah sudah root, jika tidak: sudo otomatis
- **Detect OS** — ubuntu/debian/centos/rhel/rocky
- **Concurrent** — update max 3 server bersamaan (bisa diubah)
- **Live log** — per server, per step, berwarna (OK/ERROR/WARN/CMD)

## Format list-server.txt

```
# ip;username;password;sudopassword
192.168.1.10;root;rootpassword;
192.168.1.11;admin;adminpass;sudosecret
mail.example.com;zimbra;pass123;rootpass
```

- Kolom ke-4 (`sudopassword`) opsional — isi jika user bukan root

## Build & Run

```bash
# Install dependencies
go mod tidy

# Build
make build

# Jalankan (default: list-server.txt di folder yang sama)
./zimbra-ssl-updater

# Atau dengan file server custom
./zimbra-ssl-updater /path/to/servers.txt

# Cross-compile untuk deploy ke Linux server
make build-linux
```

## File yang dibutuhkan

| File | Keterangan |
|---|---|
| `cert.pem` | Certificate utama |
| `privkey.pem` | Private key |
| `chain.pem` | Chain/intermediate cert |
| ISRG Root X1 | (opsional) Jika tidak diisi, akan download otomatis |

## Alur kerja

```
1. Input domain
2. Input path cert/key/chain
3. Validasi cert lokal (cert valid? key match? domain match?)
4. Tampilkan summary + konfirmasi
5. SSH ke semua server:
   a. Cek privilege (root/sudo)
   b. Detect OS
   c. Upload cert files via SSH
   d. Build chainZimbra (chain + ISRG root)
   e. Copy key → /opt/zimbra/ssl/zimbra/commercial/commercial.key
   f. zmcertmgr deploycrt comm
   g. zmcontrol restart
   h. Cleanup temp files
6. Tampilkan hasil & log lengkap
```

## Keamanan

- Password hanya ada di memori saat runtime
- `HostKeyCallback` diset `InsecureIgnoreHostKey` — untuk production gunakan known_hosts
- Jalankan sebagai user yang sudah trusted di jaringan internal
