#!/usr/bin/env node
// Verifies the release directory: exactly seven packages, a valid SHA-256
// manifest, and every bundled engine matching the per-package manifest.
//
// Usage: node scripts/verify-vsix.mjs [release-dir]   (default: dist/release)
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

const dir = path.resolve(process.argv[2] ?? "dist/release");
const packages = readdirSync(dir)
  .filter((f) => f.startsWith("PushShield-") && f.endsWith(".vsix"))
  .sort();

if (packages.length !== 7) {
  throw new Error(`expected seven packages in ${dir}, found ${packages.length}`);
}

// `sha256sum -c` on Linux/macOS, but the lock-step implementation below keeps
// this check identical on Windows where the tool is not always present.
const sums = new Map(
  readFileSync(path.join(dir, "SHA256SUMS"), "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => {
      const m = /^([0-9a-f]{64}) \*(.+)$/.exec(line.trim());
      if (!m) throw new Error(`malformed SHA256SUMS line: ${line}`);
      return [m[2], m[1]];
    }),
);

if (sums.size !== packages.length) {
  throw new Error(`SHA256SUMS lists ${sums.size} files, expected ${packages.length}`);
}

const work = mkdtempSync(path.join(tmpdir(), "pushshield-verify-"));
for (const file of packages) {
  const bytes = readFileSync(path.join(dir, file));
  const digest = createHash("sha256").update(bytes).digest("hex");
  const expected = sums.get(file);
  if (expected === undefined) throw new Error(`${file} is missing from SHA256SUMS`);
  if (expected !== digest) throw new Error(`${file}: checksum mismatch`);

  const unpacked = path.join(work, path.basename(file, ".vsix"));
  execFileSync("unzip", ["-q", path.join(dir, file), "-d", unpacked]);

  const manifest = JSON.parse(
    readFileSync(path.join(unpacked, "extension/engine/manifest.json"), "utf8"),
  );
  const targets = Object.keys(manifest.targets);
  if (targets.length === 0) throw new Error(`${file}: package contains no engine`);

  for (const target of targets) {
    const entry = manifest.targets[target];
    const binary = path.join(unpacked, "extension/engine", target, entry.file);
    if (!existsSync(binary)) throw new Error(`${file}: missing engine for ${target}`);
    const engine = readFileSync(binary);
    if (
      engine.length !== entry.size ||
      createHash("sha256").update(engine).digest("hex") !== entry.sha256
    ) {
      throw new Error(`${file}: engine manifest mismatch for ${target}`);
    }
  }

  console.log(`${file}: checksum ok, ${targets.length} engine(s) verified`);
}

console.log(`verified ${packages.length} packages in ${dir}`);
