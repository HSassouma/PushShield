import { createHash } from "node:crypto";
import { readFile, stat, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const extensionRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "vscode-extension");
const allowedTargets = new Set(["win32-x64", "win32-arm64", "linux-x64", "linux-arm64", "darwin-x64", "darwin-arm64"]);
const [engineVersion, outputPath, ...targets] = process.argv.slice(2);
if (!engineVersion || !outputPath || targets.length === 0) {
  throw new Error("usage: node scripts/write-manifest.mjs <version> <output> <target...>");
}

const entries = {};
for (const target of targets) {
  if (!allowedTargets.has(target)) throw new Error("unsupported engine target: " + target);
  const filename = target.startsWith("win32-") ? "pushshield.exe" : "pushshield";
  const binaryPath = resolve(extensionRoot, "engine", target, filename);
  const [bytes, info] = await Promise.all([readFile(binaryPath), stat(binaryPath)]);
  if (!info.isFile() || info.size === 0) throw new Error("invalid engine binary: " + binaryPath);
  entries[target] = {
    file: filename,
    sha256: createHash("sha256").update(bytes).digest("hex"),
    size: bytes.length
  };
}
const manifest = { manifestVersion: 1, engineVersion, targets: entries };
await writeFile(outputPath, JSON.stringify(manifest, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
