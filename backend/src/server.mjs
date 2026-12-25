// Entry point backend pusat data. Jalankan lokal:
//   node backend/src/server.mjs
// Konfigurasi dari environment, lihat backend/.env.example.
// Default bind 127.0.0.1, tidak membuka ke jaringan luar sendiri.

import { createBackend } from "./app.mjs";

const backend = createBackend();
const address = await backend.listen();
process.stdout.write(`${JSON.stringify({
  ts: new Date().toISOString(), level: "info", msg: "fonsara_backend_listening",
  host: address.address, port: address.port, network: backend.config.network,
  store: backend.store.kind, guardConfigured: backend.config.guardConfigured,
  authConfigured: backend.config.apiKeys.length > 0,
})}\n`);

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, async () => {
    await backend.close();
    process.exit(0);
  });
}
