# Fonsara Backend Pusat Data

Kode diterbitkan 25 Desember 2026 malam WIB. Deployment publik
same origin di fonsara.pages.dev lewat Cloudflare Pages Functions
dan D1 sejak 26 Desember 2026 dini hari WIB. Data plane beta
testnet dibuka 26 Desember 2026 pagi WIB atas persetujuan fertamax,
hash API key dan trust root guard beta terpasang sebagai secret
deployment, healthz dan readyz hijau, endpoint terproteksi jalan
dengan auth role reader writer admin, rate limit persisten, dan
idempotency. Trust root, attestor, oracle signer, dan bridge
operator beta adalah pihak self issued untuk aset test FTEST backend beta terpisah CBSYOQZR3KDRN22OXT2KBNMY3IV4UCQTALEXFUYX2V4M7VWUZNNIWODO, bukan FTEST guard v2 tercatat CALVDZGVU2MCZC7Q433UESFSPLSEIX4RSM53GWW5UY7ZJQUEFE36SAU3,
bukan attestor produksi, oracle independen, atau RWA asli. Key
writer dan admin tidak publik. Key reader beta publik read only
dan rate limited ada di README root. Detail dan batasnya di
backend/deploy/README.md. Backend ini pusat data dua
jenis satu loop. Jenis satu Attested Collateral Guard untuk repo dan
lending aset tokenisasi. Jenis dua API marketplace attestation
refresh dengan PQ receipt digest sebagai komponen. Agent lending
membeli attestation refresh dari attestor seller, guard mengonsumsi
bundle persis itu untuk keputusan borrow, digest mengikat payment
hash, attestation hash, dan guard decision hash. Attestation basi,
SLA breach, atau payment asset fake berarti borrow tertutup, repay
dan tambah collateral tetap terbuka.

## Batas jujur

Testnet saja, jaringan dikunci stellar:testnet dan URL RPC mainnet
ditolak saat startup. Backend tidak menandatangani pembayaran, tidak
memegang private key attestor atau payer, tidak mengirim transaksi,
dan tidak menyentuh mainnet. Outcome purchase pada endpoint loop
adalah catatan pemanggil, bukan bukti settlement yang diverifikasi
backend. Pelanggan, payer, tester, integrator, revenue, dan moat
nol. Harga 0,01 USDC testnet per refresh dan pilot 499 dolar per
bulan hipotesis belum valid. RWA asli, attestor produksi, oracle
independen, bridge, credential provider, likuidasi, redemption,
custody, audit, dan ZK tidak diklaim.

## Menjalankan lokal

Butuh Node 20 ke atas, tanpa dependency baru. SQLite memakai
node:sqlite bila runtime menyediakan, Node 22.5 ke atas. Di bawah
itu persistence otomatis file JSON atomik dan health melaporkan
store file, tidak pernah mengaku sqlite.

Salin backend/.env.example menjadi .env lokal yang gitignored, isi
sendiri, jangan commit. API key asli tidak pernah disimpan server,
konfigurasi hanya hash sha256 key dengan format
id:role:sha256hex dipisah koma, role reader, writer, atau admin.
Buat hash key dengan perintah printf dan sha256sum di mesin sendiri.

Jalankan dari root repo.

    npm run backend

Default bind 127.0.0.1 port 8787. Tanpa API key terkonfigurasi
endpoint terproteksi menjawab 503 dan tertutup. Tanpa trust root,
asset contract, dan allowed origins, endpoint attestation, guard,
dan loop menjawab 503 guard_not_configured. Registry, indexer,
catalog, dan quorum tetap bisa dipakai untuk menyiapkan data.

## Endpoint

Dokumen mesin lengkap di backend/openapi.json dan disajikan di
GET /openapi.json. Ringkasnya.

Publik: GET /healthz, GET /readyz, GET /openapi.json.

Reader: GET /metrics, GET /v1/catalog,
GET /v1/attestations/latest, GET /v1/attestations/{hash},
GET /v1/guard/decisions, GET /v1/guard/decisions/{hash},
GET /v1/loop/records, GET /v1/loop/records/{digest},
GET /v1/bridge/routes, GET /v1/bridge/records,
GET /v1/bridge/records/{hash},
GET /v1/registry/entries, GET /v1/registry/entries/{id},
GET /v1/indexer/records, GET /v1/indexer/verify,
GET /v1/indexer/head, GET /v1/rpc/health.

Writer: POST /v1/attestations/refresh,
POST /v1/guard/decisions, POST /v1/loop/buy-and-borrow,
POST /v1/bridge/wallet/connect, POST /v1/bridge/wallet/sign-intent,
POST /v1/bridge/quotes, POST /v1/bridge/checkouts,
POST /v1/bridge/records/{hash}/pay-refresh,
POST /v1/rpc/quorum.

Admin: POST /v1/registry/entries,
POST /v1/registry/entries/{id}/rotate,
POST /v1/registry/entries/{id}/revoke,
POST /v1/registry/expire-sweep, GET /v1/registry/audit.

Auth memakai header Authorization Bearer atau x-api-key. Role
berjenjang, admin bisa semua, writer bisa reader, reader hanya
baca. Rate limit fixed window per API key plus hash IP, atau per
hash IP untuk yang belum terauthentikasi, default 120 per 60
detik, health dikecualikan. Bucket disimpan di store pusat data,
jadi limit berlaku lintas request dan instance worker. Lewat
batas menjawab 429 dengan header Retry-After.

Uang dan jumlah selalu string desimal di JSON, tidak pernah float.
Error selalu bentuk error.code, error.message, error.requestId.
Setiap respons membawa header x-request-id, request id dari
pemanggil diteruskan bila bentuknya aman.

Endpoint refresh, guard decision, loop, dan bridge menerima header
Idempotency-Key. Key sama dengan body sama memutar ulang respons
pertama dengan header idempotent-replay true. Key sama dengan body
beda menjawab 409.

## Perilaku tiap layanan

Attestation refresh. Seller attestor mengirim bundle bertanda
tangan. Backend memvalidasi tanda tangan credential, attestation,
oracle, dan provenance, kesegaran attestation dan oracle dan
revocation snapshot 3600 detik, deviasi oracle maksimal 200 bps,
coverage cadangan menutup supply kali NAV, provenance binding,
origin allowlist, attestor terdaftar aktif di registry dan kunci
publiknya cocok, seller aktif bila sellerId dikirim. Bundle
diterima menjadi latest per asset dan bisa diambil per hash.
Bundle ditolak menjawab 422 dengan reasons dan checks, tidak
menjadi latest, dan tetap tercatat di indexer. Hash yang sama
dikirim ulang adalah duplicate idempoten.

Guard decision service. Menerima bundle langsung atau
attestationHash dari pusat data, lalu evaluateBorrow dari
combination-loop yang memutuskan, LTV 50 persen, parameter sama
dengan permukaan lain. Keputusan terbuka dan tertutup sama sama
disimpan per decision hash dan tercatat. Borrow tertutup tidak
memblokir repay dan tambah collateral pada field actions.

Loop dua jenis. Menerima bundle atau attestationHash, posisi
collateral dan debt, dan outcome purchase catatan pemanggil.
buyAttestationAndBorrow dari two-type-loop menjalankan satu loop,
payment blocked berhenti sebelum signing dengan merchantSignatures
dari catatan pemanggil, SLA breach refund komponen dan borrow
tidak dicoba, attestation terkirim lalu guard memutuskan. Record
disimpan per digest dan semua outcome tercatat termasuk gagal.

Registry tata kelola. Entry attestor, oracle_signer,
bridge_operator, issuer, seller, asset. Admin membuat, rotate
kunci publik dengan versi naik dan kunci lama tercatat, revoke
dengan alasan, dan expire sweep untuk entry lewat expiresAt.
Status efektif dihitung dari waktu, entry aktif yang expiry nya
lewat sudah expired sebelum sweep. Revoke dan expired fail closed
untuk refresh. Audit dibaca dari indexer, satu sumber kebenaran,
termasuk operasi yang ditolak seperti duplicate dan rotate entry
tidak aktif.

Indexer record hash chain. Setiap refresh, keputusan guard, record
loop, operasi registry, quorum RPC, auth gagal, rate limit breach
pertama per window, dan validasi gagal dicatat berurutan dengan
hash yang mengikat isi dan hash sebelumnya. GET /v1/indexer/verify
memverifikasi ulang seluruh rantai. Rantai rusak saat startup
membuat backend berhenti, bukan memulai rantai baru. Field
berbau secret ditolak masuk record. Ini indexer lokal atas
kejadian backend sendiri, bukan chain indexer.

Quorum RPC. Semua endpoint RPC testnet ditanya paralel dengan
timeout per endpoint, default 4000 milidetik. Hasil dipercaya
hanya bila minimal quorum, default mayoritas, menjawab hasil yang
sama persis secara kanonik. Timeout, endpoint mati, atau hasil
berbeda tanpa mayoritas menjawab 503 fail closed dengan rincian
per endpoint dan tercatat. Hanya method baca yang diizinkan,
getHealth, getLatestLedger, getNetwork, getFeeStats,
getLedgerEntries, getTransaction, getTransactions, getEvents.
sendTransaction dan method tulis lain ditolak 400.

Observability. GET /healthz melaporkan status, versi, jaringan,
backend store, konfigurasi auth dan guard, jumlah record dan head
indexer. GET /readyz memverifikasi chain dan menjawab 503 bila
auth atau guard belum terkonfigurasi atau chain rusak. GET
/metrics format Prometheus untuk reader, counter HTTP per method
route status, durasi, indexer per type outcome, keputusan guard,
refresh, loop, quorum, auth gagal, rate limited, plus gauge
uptime, record, entry registry, attestation tersimpan. Counter
disimpan di store pusat data dan di-flush akhir request, tidak
reset tiap request worker. Log satu
baris JSON per request ke stdout berisi request id, method, route
template, status, durasi, actor id API key. Log tidak memuat API
key, body, atau IP mentah.

Persistence. FONSARA_STORE_BACKEND auto, sqlite, file, atau
memory. Auto memilih SQLite bila path berakhiran sqlite atau db
dan node:sqlite tersedia, selain itu file JSON di path yang sama
ditambah akhiran json. File ditulis atomik lewat file sementara,
fsync, lalu rename. Semua operasi sinkron satu proses, aman untuk
staging lokal satu instance. Multi instance, replikasi, dan
database terkelola tidak diklaim. Backup cukup salin file store
saat backend berhenti, untuk SQLite salin juga file wal dan shm
bila ada, atau hentikan backend dulu supaya wal tercheckpoint.

## Konfigurasi

Lihat backend/.env.example, semua nama tanpa nilai. Yang penting
FONSARA_API_KEY_HASHES, FONSARA_TRUST_ROOT_PUBLIC_KEY_HEX,
FONSARA_ASSET_CONTRACT, FONSARA_ALLOWED_ORIGINS_JSON berupa array
objek originChain, bridgeId, originAsset, FONSARA_RPC_URLS daftar
URL testnet dipisah koma, FONSARA_RPC_TIMEOUT_MS,
FONSARA_RPC_MIN_QUORUM nol berarti mayoritas,
FONSARA_RATE_LIMIT_MAX, FONSARA_RATE_LIMIT_WINDOW_MS,
FONSARA_BODY_LIMIT_BYTES, FONSARA_STORE_BACKEND,
FONSARA_STORE_PATH, FONSARA_LOG_LEVEL silent untuk mematikan log
request, HOST, PORT.

Rotate API key berarti ganti hash di konfigurasi lalu restart,
key lama langsung tidak berlaku. Rotate kunci attestor lewat
endpoint registry, bundle dengan kunci lama sesudah rotate
ditolak sampai attestor menandatangani dengan kunci baru dan
credential diperbarui.

## Test

    npm run test:backend
    npm test

Test backend memakai fetch RPC palsu dan key test proses lokal,
tidak ada jaringan luar. CI menjalankan npm test di Node 20, 22,
24, syntax check semua file termasuk backend/src, parse OpenAPI,
dan npm pack dry run. Di Node 20 test SQLite dilewati dengan
alasan eksplisit karena node:sqlite belum ada, jalur file yang
diuji penuh.

Bridge checkout. Checkout hidup di dalam Fonsara, bukan platform
lain. Empat rute, rupiah anchor onramp dan Solana, BNB Chain, dan
Ethereum USDC cross chain provenance, semua ke USDC Stellar
testnet. Wallet konek non custody dengan mock signer deterministic
staging, secret tidak pernah diminta, tanda tangan mock bukan
kriptografis. Adapter testnet deterministik memberi quote fee,
slippage, expiry 120 detik, status, dan record hash chain lewat
indexer termasuk yang BLOCKED_UNKNOWN. Checkout simulated yang
selesai bisa membayar attestation refresh API 0,01 USDC simulated
yang mengikat record hash checkout. Partner anchor, operator
bridge, rate live, KYC, finality chain asal, dan settlement
UNKNOWN. Quote fixture tidak memindahkan dana, tanda tangan bridge
nol, bridge nyata dan mainnet tidak diklaim.
