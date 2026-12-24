import { defineConfig } from "vite";
import voidshield from "@voidshield/vite";

export default defineConfig({
  plugins: [
    voidshield({
      seed: "test-v9",
      serverKeyEndpoint: "/__voidshield/key",
    }),
  ],
  build: {
    minify: false,
  },
});
