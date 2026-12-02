import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/cli.ts"],
  format: ["esm"],
  target: "node24",
  platform: "node",
  outDir: "dist",
  clean: true,
  sourcemap: true,
  splitting: true,
  dts: false,
  removeNodeProtocol: false,
  banner: {
    js: "#!/usr/bin/env node",
  },
  external: ["@napi-rs/keyring"],
});
