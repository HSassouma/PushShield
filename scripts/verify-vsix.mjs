#!/usr/bin/env node
// Verifies the release directory: exactly seven packages, a valid SHA-256
// manifest, and every bundled engine matching the per-package manifest.
// It also checks that each package declares the platform its filename claims,
// so a package can never be published under the wrong target.
//
// Usage: node scripts/verify-vsix.mjs [release-dir]   (default: dist/release)
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

const platformTargets = [
  "win32-x64",
  "win32-arm64",
  "linux-x64",
  "linux-arm64",
  "darwin-x64",
  "darwin-arm64",
];

const dir = path.resolve(process.argv[2] ?? "dist/release");
const packages = readdirSync(dir)
  .filter((f) => f.startsWith("PushShield-") && f.endsWith(".vsix"))
  .sort();

if (packages.length !== 7) {
  throw new Error(`expected seven packages in ${dir}, found ${packages.length}`);
}

// Map each package to the target its filename claims: one package per platform
// plus exactly one universal fallback.
const claimed = new Map();
for (const file of packages) {
  const target =
    platformTargets.find((t) => file.endsWith(`-${t}.vsix`)) ??
    (file.endsWith("-universal.vsix") ? "universal" : undefined);
  if (target === undefined) throw new Error(`${file}: unrecognised package name`);
  if ([...claimed.values()].includes(target)) throw new Error(`${file}: duplicate ${target} package`);
  claimed.set(file, target);
}
const missing = platformTargets.filter((t) => ![...claimed.values()].includes(t));
if (missing.length > 0) throw new Error(`missing platform packages: ${missing.join(", ")}`);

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
  const target = claimed.get(file);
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

  const expectedEngines = target === "universal" ? platformTargets : [target];
  if (
    targets.length !== expectedEngines.length ||
    !expectedEngines.every((t) => targets.includes(t))
  ) {
    throw new Error(
      `${file}: expected engines ${expectedEngines.join(", ")}, found ${targets.join(", ")}`,
    );
  }

  // The VSIX identity is what vsce publishes under: it must match the filename.
  const identity = /<Identity\b[^>]*>/.exec(
    execFileSync("unzip", ["-p", path.join(dir, file), "extension.vsixmanifest"], {
      encoding: "utf8",
    }),
  )?.[0];
  if (!identity) throw new Error(`${file}: no Identity element in the VSIX manifest`);
  const declared = /\bTargetPlatform="([^"]+)"/.exec(identity)?.[1];
  if (target === "universal" ? declared !== undefined : declared !== target) {
    throw new Error(`${file}: declares target platform ${declared ?? "none"}, expected ${target}`);
  }

  for (const t of targets) {
    const entry = manifest.targets[t];
    const binary = path.join(unpacked, "extension/engine", t, entry.file);
    if (!existsSync(binary)) throw new Error(`${file}: missing engine for ${t}`);
    const engine = readFileSync(binary);
    if (
      engine.length !== entry.size ||
      createHash("sha256").update(engine).digest("hex") !== entry.sha256
    ) {
      throw new Error(`${file}: engine manifest mismatch for ${t}`);
    }
  }

  console.log(`${file}: checksum ok, ${targets.length} engine(s) verified`);
}

console.log(`verified ${packages.length} packages in ${dir}`);
