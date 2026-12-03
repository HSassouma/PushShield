import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, stat, writeFile } from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { test, type TestContext } from "node:test";
import { pruneOldEngineVersions, provisionEngine, ProvisionError } from "./provision";

const VERSION = "1.2.3";
const FILENAME = process.platform === "win32" ? "pushshield.exe" : "pushshield";
const TARGET = process.platform + "-" + process.arch;

async function fixture(t: TestContext): Promise<{ root: string; engine: Buffer }> {
  const root = await mkdirTemp();
  const engine = Buffer.from("#!/bin/sh\nexit 0\n");
  const hash = createHash("sha256").update(engine).digest("hex");
  await mkdir(path.join(root, "engine", TARGET), { recursive: true });
  await writeFile(path.join(root, "engine", TARGET, FILENAME), engine, { mode: 0o755 });
  await writeFile(
    path.join(root, "engine", "manifest.json"),
    JSON.stringify({
      manifestVersion: 1,
      engineVersion: VERSION,
      targets: { [TARGET]: { file: FILENAME, sha256: hash, size: engine.length } }
    })
  );
  const previousLocal = process.env.LOCALAPPDATA;
  const previousApp = process.env.APPDATA;
  const previousXdg = process.env.XDG_DATA_HOME;
  const store = await mkdirTemp();
  process.env.LOCALAPPDATA = store;
  process.env.APPDATA = store;
  process.env.XDG_DATA_HOME = store;
  t.after(() => {
    if (previousLocal === undefined) delete process.env.LOCALAPPDATA;
    else process.env.LOCALAPPDATA = previousLocal;
    if (previousApp === undefined) delete process.env.APPDATA;
    else process.env.APPDATA = previousApp;
    if (previousXdg === undefined) delete process.env.XDG_DATA_HOME;
    else process.env.XDG_DATA_HOME = previousXdg;
  });
  return { root, engine };
}

async function mkdirTemp(): Promise<string> {
  return mkdtemp(path.join(os.tmpdir(), "pushshield-ext-"));
}

test("provisions and verifies the bundled engine", async (t) => {
  const { root, engine } = await fixture(t);
  const installed = await provisionEngine(root, VERSION);
  assert.equal(installed.engineVersion, VERSION);
  assert.equal(installed.target, TARGET);
  assert.ok(installed.executablePath.startsWith(installed.storeRoot));
  const bytes = await readFile(installed.executablePath);
  assert.deepEqual(bytes, engine);
  if (process.platform !== "win32") {
    const mode = (await stat(installed.executablePath)).mode;
    assert.ok((mode & 0o111) !== 0, "engine is not executable");
  }
});

test("rejects a version mismatch", async (t) => {
  const { root } = await fixture(t);
  await assert.rejects(provisionEngine(root, "9.9.9"), ProvisionError);
});

test("rejects a missing target", async (t) => {
  const { root } = await fixture(t);
  const manifestPath = path.join(root, "engine", "manifest.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  manifest.targets = {};
  await writeFile(manifestPath, JSON.stringify(manifest));
  await assert.rejects(provisionEngine(root, VERSION), /does not include a PushShield engine/);
});

test("rejects a tampered manifest entry", async (t) => {
  const { root } = await fixture(t);
  const manifestPath = path.join(root, "engine", "manifest.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  manifest.targets[TARGET].sha256 = "not-a-hash";
  await writeFile(manifestPath, JSON.stringify(manifest));
  await assert.rejects(provisionEngine(root, VERSION), /invalid entry/);
});

test("rejects a tampered engine binary", async (t) => {
  const { root } = await fixture(t);
  await writeFile(path.join(root, "engine", TARGET, FILENAME), "tampered");
  await assert.rejects(provisionEngine(root, VERSION), /failed its SHA-256 check/);
});

test("rejects an invalid manifest", async (t) => {
  const { root } = await fixture(t);
  await writeFile(path.join(root, "engine", "manifest.json"), JSON.stringify({ manifestVersion: 2 }));
  await assert.rejects(provisionEngine(root, VERSION), /manifest is missing or invalid/);
});

test("replaces a corrupted store copy", async (t) => {
  const { root, engine } = await fixture(t);
  const first = await provisionEngine(root, VERSION);
  await writeFile(first.executablePath, "corrupted");
  const second = await provisionEngine(root, VERSION);
  assert.deepEqual(await readFile(second.executablePath), engine);
});

test("prunes only older recognizable engine directories", async () => {
  const store = await mkdirTemp();
  const makeVersion = async (name: string, withEngine: boolean): Promise<void> => {
    const dir = path.join(store, name);
    await mkdir(dir, { recursive: true });
    if (withEngine) await writeFile(path.join(dir, FILENAME), "old");
  };
  await makeVersion("0.9.0", true);
  await makeVersion("1.1.9", true);
  await makeVersion("1.2.3", true);
  await makeVersion("1.2.3-beta.1", true);
  await makeVersion("2.0.0", true);
  await makeVersion("1.0.0", false);
  await makeVersion("userdata", true);
  await writeFile(path.join(store, "0.5.0"), "not a directory");

  await pruneOldEngineVersions(store, "1.2.3");

  const remaining = async (name: string): Promise<boolean> => {
    try {
      await stat(path.join(store, name));
      return true;
    } catch {
      return false;
    }
  };
  assert.equal(await remaining("0.9.0"), false);
  assert.equal(await remaining("1.1.9"), false);
  assert.equal(await remaining("1.2.3"), true);
  assert.equal(await remaining("1.2.3-beta.1"), true);
  assert.equal(await remaining("2.0.0"), true);
  assert.equal(await remaining("1.0.0"), true, "directory without an engine file must be kept");
  assert.equal(await remaining("userdata"), true, "non-version directory must be kept");
});

test("refuses to prune with an unrecognized current version", async () => {
  const store = await mkdirTemp();
  const dir = path.join(store, "0.0.1");
  await mkdir(dir, { recursive: true });
  await writeFile(path.join(dir, FILENAME), "old");
  await pruneOldEngineVersions(store, "development");
  assert.ok(await stat(path.join(dir, FILENAME)));
});
