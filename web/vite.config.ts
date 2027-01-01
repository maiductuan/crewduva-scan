// SPDX-License-Identifier: AGPL-3.0-only

import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  // Hai trang: ứng dụng và tài liệu API (/docs.html).
  build: { rolldownOptions: { input: ["index.html", "docs.html"] }, chunkSizeWarningLimit: 1600 },
  server: { port: 4201, proxy: { "/api": "http://127.0.0.1:4200" } },
});
