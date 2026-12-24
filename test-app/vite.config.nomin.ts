import { defineConfig } from "vite";
import voidshield from "@voidshield/vite";

export default defineConfig({
  plugins: [voidshield({ seed: "test-2024" })],
  build: { minify: false },
});
