import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    // dev: проксируем API на локальный backend (прод — Caddy на том же origin)
    proxy: {
      "/auth": "http://localhost:8080",
      "/scans": "http://localhost:8080",
      "/billing": "http://localhost:8080",
      "/health": "http://localhost:8080",
    },
  },
});
