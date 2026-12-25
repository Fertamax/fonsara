# Deployment backend pusat data Fonsara

Deployment publik same origin sejak 26 Desember 2026 dini hari WIB.
Situs dan backend satu origin TLS di https://fonsara.pages.dev,
backend menjawab GET /healthz, GET /readyz, GET /openapi.json, dan
rute /v1 serta /metrics dari modul backend/src yang sama dengan
staging lokal. Status degraded jujur, API key belum dikonfigurasi
dan trust root guard belum dikonfigurasi, jadi readyz 503 dan semua
endpoint terproteksi tertutup 503 auth_not_configured. Pelanggan,
payer, tester, integrator, revenue, moat nol. Testnet saja,
mainnet tidak diklaim, private key tidak dipegang, transaksi tidak
dikirim.

## Arsitektur

Cloudflare Pages advanced mode. Berkas _worker.js dari
worker-entry.mjs mencegat path API dan menjalankan createBackend
dengan store blob D1, path lain disajikan dari binding ASSETS
dengan header keamanan yang sama seperti site/_headers. Path
/_worker dan /_worker.js menjawab 404.

Persistence D1 database fonsara-central, satu baris tabel
fonsara_state berisi state JSON berversi, bentuk yang sama dengan
file store lokal. Tiap request membaca state, menjalankan handler
sinkron backend, menulis balik hanya bila berubah dengan cek versi
optimistik, konflik diulang maksimal tiga kali lalu 503 fail
closed. Indexer hash chain di dalam state itu, rantai diverifikasi
backend seperti lokal.

Batas deployment ini dinyatakan apa adanya. Rate limit dan metrics
per instance request, tidak efektif lintas request, endpoint
terproteksi tertutup jadi tidak ada permukaan tulis publik. State
satu blob cocok staging, bukan skala produksi, record indexer
tumbuh di dalam blob. Quorum RPC, refresh, guard, loop, registry,
dan bridge memakai kode yang sama, semuanya tertutup sampai API
key dan konfigurasi guard dipasang lewat secret deployment oleh
fertamax. Tidak ada secret baru yang dibuat untuk deployment ini.

## Build dan deploy ulang

    node backend/deploy/build.mjs
    node --test backend/deploy/worker.test.mjs

Build menyusun backend/deploy/dist dari site dan backend/src,
patch mekanis terassert di build.mjs, gagal keras bila sumber
berubah bentuk. Deploy preview dulu, uji, baru produksi.

    npx wrangler pages deploy backend/deploy/dist --project-name fonsara --branch backend-preview-20261226
    npx wrangler pages deploy backend/deploy/dist --project-name fonsara --branch main

Konfigurasi project Pages yang dibutuhkan, deployment_configs
preview dan production sama, compatibility_date 2026-12-22,
compatibility_flags nodejs_compat, binding d1_databases DB ke
database fonsara-central. Token Cloudflare yang tersimpan di
connector custom.cloudflare cukup untuk Pages dan D1, terbukti
26 Desember 2026, workers.dev subdomain tidak ada dan tidak
dibutuhkan jalur ini.

## Verifikasi dan rollback

    curl https://fonsara.pages.dev/healthz
    curl https://fonsara.pages.dev/readyz
    curl https://fonsara.pages.dev/openapi.json
    curl https://fonsara.pages.dev/v1/catalog

Health 200 degraded store d1, readyz 503 auth dan guard belum
terkonfigurasi, catalog 503 tertutup, openapi 200. Rollback ke
deployment statis sebelumnya f278869f lewat dashboard Pages atau
API deployments rollback, binding D1 dan konfigurasi tidak
mengganggu deployment statis lama. Data D1 tidak dihapus rollback.
