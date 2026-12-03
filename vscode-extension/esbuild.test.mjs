import * as esbuild from "esbuild";
import { mkdir, rm } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const extensionRoot = dirname(fileURLToPath(import.meta.url));
const outdir = resolve(extensionRoot, "dist-test");
await rm(outdir, { recursive: true, force: true });
await mkdir(outdir, { recursive: true });

await esbuild.build({
  entryPoints: [
    resolve(extensionRoot, "src", "engine", "client.test.ts"),
    resolve(extensionRoot, "src", "engine", "provision.test.ts")
  ],
  bundle: true,
  platform: "node",
  format: "cjs",
  target: "node18",
  outdir,
  outExtension: { ".js": ".cjs" },
  sourcemap: "inline",
  sourcesContent: false,
  logLevel: "info"
});
