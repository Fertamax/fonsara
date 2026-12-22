// Fonsara hero merchant: standard x402 endpoints on Stellar testnet.
// Fonsara traces every asset back to its source.

import express from "express";
import { paymentMiddlewareFromConfig } from "@x402/express";
import { HTTPFacilitatorClient } from "@x402/core/server";
import { ExactStellarScheme } from "@x402/stellar/exact/server";
import { OFFICIAL_TESTNET_USDC } from "./verifier.mjs";

export function createMerchant({ merchantAddress, fakeSac, impostorContract = null }) {
  const app = express();
  const requestLog = [];

  app.use((req, res, next) => {
    requestLog.push({
      path: req.path,
      hasPaymentSignature: Boolean(req.headers["payment-signature"]),
      at: new Date().toISOString(),
    });
    next();
  });

  const routes = {
    "GET /official": {
      accepts: {
        scheme: "exact",
        price: { asset: OFFICIAL_TESTNET_USDC.assetContract, amount: "100000" },
        network: "stellar:testnet",
        payTo: merchantAddress,
      },
      description: "Fonsara hero endpoint priced in official testnet USDC",
    },
    "GET /fake": {
      accepts: {
        scheme: "exact",
        price: { asset: fakeSac, amount: "100000" },
        network: "stellar:testnet",
        payTo: merchantAddress,
      },
      description: "Fonsara hero endpoint priced in real issued fake USDC",
    },
    "GET /official-expensive": {
      accepts: {
        scheme: "exact",
        price: { asset: OFFICIAL_TESTNET_USDC.assetContract, amount: "2000000" },
        network: "stellar:testnet",
        payTo: merchantAddress,
      },
      description: "Fonsara hero endpoint above the per-transaction policy limit",
    },
  };
  if (impostorContract) {
    routes["GET /impostor"] = {
      accepts: {
        scheme: "exact",
        price: { asset: impostorContract, amount: "100000" },
        network: "stellar:testnet",
        payTo: merchantAddress,
      },
      description: "Fonsara hero endpoint priced in a SEP-41 impostor token symbol USDC",
    };
  }

  app.use(
    paymentMiddlewareFromConfig(
      routes,
      new HTTPFacilitatorClient({ url: "https://x402.org/facilitator" }),
      [{ network: "stellar:testnet", server: new ExactStellarScheme() }],
    ),
  );

  const handlerPaths = ["/official", "/fake", "/official-expensive", ...(impostorContract ? ["/impostor"] : [])];
  for (const path of handlerPaths) {
    app.get(path, (req, res) => {
      res.json({ ok: true, resource: path, product: "Fonsara" });
    });
  }

  return { app, requestLog };
}
