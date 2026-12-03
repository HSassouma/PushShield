import * as esbuild from "esbuild";
import { mkdir } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const extensionRoot = dirname(fileURLToPath(import.meta.url));
const production = process.argv.includes("--production");
const watch = process.argv.includes("--watch");
const output = resolve(extensionRoot, "dist", "extension.js");
await mkdir(dirname(output), { recursive: true });

const options = {
  entryPoints: [resolve(extensionRoot, "src", "extension.ts")],
  bundle: true,
  platform: "node",
  format: "cjs",
  target: "node18",
  external: ["vscode"],
  outfile: output,
  minify: production,
  sourcemap: !production,
  sourcesContent: false,
  legalComments: "none",
  logLevel: "info"
};

if (watch) {
  const context = await esbuild.context(options);
  await context.watch();
  console.log("Watching PushShield extension sources.");
} else {
  await esbuild.build(options);
}
