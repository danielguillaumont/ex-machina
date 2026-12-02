import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// The site is served from GitHub Pages at /ex-machina/ (a project site).
export default defineConfig({
  base: "/ex-machina/",
  plugins: [react()],
  build: { sourcemap: false },
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
  },
});
