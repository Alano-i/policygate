import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  base: "/",
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8080",
        ws: true,
      },
      "/sub": "http://127.0.0.1:8080",
      "/iptv": "http://127.0.0.1:8080",
      "/health": "http://127.0.0.1:8080",
    },
  },
});
