import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import ssl from "@vitejs/plugin-basic-ssl";

// The API wants HTTPS and its own origin: in development the page is served
// over HTTPS and the API is reached through this server, at the same origin.
// `cargo run -p waf-api --example dev` runs one at 127.0.0.1:7702.
const api = { "/api": { target: "http://127.0.0.1:7702", changeOrigin: false } };

export default defineConfig({
  plugins: [svelte(), ssl()],
  server: {
    host: true,
    // a browser in a container reaches this machine by that name
    allowedHosts: ["host.docker.internal"],
    proxy: api,
  },
  // the build, under the policy the API serves it with (crates/api/src/files.rs)
  preview: {
    host: true,
    allowedHosts: ["host.docker.internal"],
    proxy: api,
    headers: {
      "Content-Security-Policy":
        "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    },
  },
  build: { outDir: "dist", assetsInlineLimit: 0, sourcemap: false },
});
