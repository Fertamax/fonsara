# Deployment backend pusat data Fonsara

Deployment publik same origin sejak 26 Desember 2026 dini hari WIB.
Situs dan backend satu origin TLS di https://fonsara.pages.dev,
backend menjawab GET /healthz, GET /readyz, GET /openapi.json, dan
rute /v1 serta /metrics dari modul backend/src yang sama dengan
staging lokal. Data plane beta testnet dibuka 26 Desember 2026
pagi WIB atas persetujuan fertamax. Healthz dan readyz hijau,
catalog, metrics, attestation refresh, guard decision, loop
record, registry, bridge record, dan indexer jalan di belakang
auth hash API key role reader, writer, admin, dengan rate limit
persisten dan idempotency key. Trust root dan attestor beta
self issued untuk aset test FTEST, bukan attestor produksi,
oracle independen, atau RWA asli. Key reader beta publik read
only ada di README root, key writer dan admin tidak publik.
Pelanggan, payer, tester, integrator, revenue, moat nol. Testnet
saja, mainnet tidak diklaim, custody tidak diambil, private key
pihak lain tidak dipegang backend, transaksi tidak dikirim,
bridge tetap simulated dengan partner dan settlement UNKNOWN.

## Arsitektur

Cloudflare Pages advanced mode. Berkas _worker.js dari
worker-entry.mjs mencegat path API dan menjalankan createBackend
dengan store blob D1, path lain disajikan dari binding ASSETS
dengan header keamanan yang sama seperti site/_headers. Path
/_worker dan /_worker.js menjawab 404.

Konfigurasi hanya dari environment deployment. Hash API key dan
trust root public key dipasang sebagai secret_text
FONSARA_API_KEY_HASHES dan FONSARA_TRUST_ROOT_PUBLIC_KEY_HEX,
asset contract dan allowed origins sebagai konfigurasi
FONSARA_ASSET_CONTRACT dan FONSARA_ALLOWED_ORIGINS_JSON. Nilai
secret tidak ada di repo ini. Tanpa konfigurasi itu health
degraded, readyz 503, dan endpoint terproteksi tertutup.
Konfigurasi rusak menjawab 503 central_config_invalid, fail
closed, tanpa membocorkan nilai.

Persistence D1 database fonsara-central, satu baris tabel
fonsara_state berisi state JSON berversi, bentuk yang sama dengan
file store lokal. Tiap request membaca state, menjalankan handler
sinkron backend, menulis balik hanya bila berubah dengan cek versi
optimistik, konflik diulang maksimal tiga kali lalu 503 fail
closed. Indexer hash chain, bucket rate limit, counter metrics,
dan record idempotency di dalam state itu, jadi semuanya berlaku
lintas request dan instance worker. Bucket rate limit kedaluwarsa
dibuang saat cek berikutnya.

Batas deployment ini dinyatakan apa adanya. State satu blob cocok
beta staging, bukan skala produksi, record indexer tumbuh di
dalam blob dan tiap request API yang mengubah counter atau bucket
menulis ulang blob. Quorum RPC hanya method baca testnet. Refresh
menerima bundle bertanda tangan pihak beta self issued, itu bukti
jalur data plane, bukan bukti cadangan RWA asli. Bridge quote dan
checkout simulated, partner anchor dan operator, rate live, KYC,
finality, dan settlement UNKNOWN.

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
database fonsara-central, env secret dan konfigurasi di atas.
Token Cloudflare yang tersimpan di connector custom.cloudflare
cukup untuk Pages dan D1, terbukti 26 Desember 2026, workers.dev
subdomain tidak ada dan tidak dibutuhkan jalur ini.

## Verifikasi dan rollback

    curl https://fonsara.pages.dev/healthz
    curl https://fonsara.pages.dev/readyz
    curl https://fonsara.pages.dev/openapi.json
    curl -H "Authorization: Bearer fonsara-beta-reader-KPxqiWbBn3VGvAJc470WV1c0" https://fonsara.pages.dev/v1/catalog

Health 200 status ok dataPlane beta_testnet_open store d1,
readyz 200 ready true, catalog tanpa key 401, catalog dengan
reader beta publik 200, openapi 200. Rollback kode ke deployment
sebelumnya lewat dashboard Pages atau API deployments rollback.
Menutup data plane lagi berarti menghapus env secret dan
konfigurasi guard dari deployment_configs lalu redeploy, health
kembali degraded dan endpoint terproteksi tertutup. Data D1 tidak
dihapus rollback.
