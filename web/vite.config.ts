import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The API (breachzero serve) runs on 8787; the dev server proxies /api to it, including the event streams.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: "127.0.0.1",
    port: Number(process.env.PORT) || 5174,
    strictPort: true,
    proxy: { "/api": { target: process.env.BREACHZERO_API ?? "http://127.0.0.1:8787", changeOrigin: false } },
  },
});
