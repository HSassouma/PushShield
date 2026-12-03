import { createHash, randomBytes } from "crypto";
import { constants as fsConstants } from "fs";
import { access, chmod, lstat, mkdir, open, readFile, readdir, rename, rm } from "fs/promises";
import * as os from "os";
import * as path from "path";

interface TargetEntry {
  file: string;
  sha256: string;
  size: number;
}

interface EngineManifest {
  manifestVersion: number;
  engineVersion: string;
  targets: Record<string, TargetEntry>;
}

export interface EngineInstallation {
  executablePath: string;
  engineVersion: string;
  target: string;
  storeRoot: string;
  versionDirectory: string;
}

export class ProvisionError extends Error {}

function targetFor(platform: string, arch: string): string {
  if (["win32", "linux", "darwin"].includes(platform) && ["x64", "arm64"].includes(arch)) {
    return platform + "-" + arch;
  }
  return platform + "-" + arch;
}

function storeBase(platform: string): string {
  if (platform === "win32") {
    return process.env.LOCALAPPDATA || process.env.APPDATA || path.join(os.homedir(), "AppData", "Local");
  }
  if (platform === "darwin") {
    return path.join(os.homedir(), "Library", "Application Support");
  }
  return process.env.XDG_DATA_HOME || path.join(os.homedir(), ".local", "share");
}

function hash(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

async function matches(pathname: string, expectedHash: string, expectedSize: number, executable: boolean): Promise<boolean> {
  try {
    const stat = await lstat(pathname);
    if (!stat.isFile() || stat.size !== expectedSize) return false;
    if (executable && process.platform !== "win32" && (stat.mode & 0o111) === 0) return false;
    const bytes = await readFile(pathname);
    return hash(bytes) === expectedHash;
  } catch {
    return false;
  }
}

function validManifest(value: unknown): value is EngineManifest {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const m = value as Partial<EngineManifest>;
  return m.manifestVersion === 1 &&
    typeof m.engineVersion === "string" &&
    typeof m.targets === "object" && m.targets !== null && !Array.isArray(m.targets);
}

export async function provisionEngine(extensionRoot: string, expectedVersion: string): Promise<EngineInstallation> {
  const target = targetFor(process.platform, process.arch);
  const manifestPath = path.join(extensionRoot, "engine", "manifest.json");
  let manifest: EngineManifest;
  try {
    const value: unknown = JSON.parse(await readFile(manifestPath, "utf8"));
    if (!validManifest(value)) throw new Error("invalid manifest");
    manifest = value;
  } catch {
    throw new ProvisionError("The bundled engine manifest is missing or invalid. Reinstall the PushShield extension.");
  }

  if (manifest.engineVersion !== expectedVersion) {
    throw new ProvisionError("The extension and bundled engine versions do not match. Reinstall or update PushShield.");
  }
  const entry = manifest.targets[target];
  if (!entry) {
    throw new ProvisionError("This package does not include a PushShield engine for " + target + ". Install the matching platform package.");
  }
  const filename = ENGINE_FILENAME;
  if (entry.file !== filename || !/^[a-f0-9]{64}$/.test(entry.sha256) || !Number.isSafeInteger(entry.size) || entry.size <= 0) {
    throw new ProvisionError("The engine manifest has an invalid entry for " + target + ". Reinstall the extension.");
  }

  const source = path.resolve(extensionRoot, "engine", target, filename);
  const bundledRoot = path.resolve(extensionRoot, "engine") + path.sep;
  if (!source.startsWith(bundledRoot)) throw new ProvisionError("The bundled engine path is invalid.");
  let bytes: Buffer;
  try {
    bytes = await readFile(source);
  } catch {
    throw new ProvisionError("The bundled engine is missing at " + source + ". Reinstall the extension.");
  }
  if (bytes.length !== entry.size || hash(bytes) !== entry.sha256) {
    throw new ProvisionError("The bundled engine failed its SHA-256 check at " + source + ". Reinstall the extension.");
  }

  const storeRoot = path.join(storeBase(process.platform), "pushshield", "engine");
  const versionDirectory = path.join(storeRoot, expectedVersion);
  const executablePath = path.join(versionDirectory, filename);
  try {
    await mkdir(versionDirectory, { recursive: true, mode: 0o700 });
  } catch {
    throw new ProvisionError("Cannot create the engine store at " + versionDirectory + ". Check permissions and reinstall PushShield.");
  }

  if (!(await matches(executablePath, entry.sha256, entry.size, true))) {
    const temporary = path.join(versionDirectory, "." + filename + "." + process.pid + "." + randomBytes(6).toString("hex") + ".tmp");
    let handle: Awaited<ReturnType<typeof open>> | undefined;
    try {
      handle = await open(temporary, "wx", 0o700);
      await handle.writeFile(bytes);
      await handle.sync();
      await handle.close();
      handle = undefined;
      if (process.platform !== "win32") await chmod(temporary, 0o755);
      try {
        await rename(temporary, executablePath);
      } catch {
        if (await matches(executablePath, entry.sha256, entry.size, true)) {
          await rm(temporary, { force: true });
        } else {
          await rm(executablePath, { force: true });
          await rename(temporary, executablePath);
        }
      }
    } catch (err) {
      if (handle) await handle.close().catch(() => undefined);
      await rm(temporary, { force: true }).catch(() => undefined);
      const detail = err instanceof Error ? err.message : "unknown filesystem error";
      throw new ProvisionError("Cannot provision the verified engine at " + executablePath + ": " + detail);
    }
  }

  if (!(await matches(executablePath, entry.sha256, entry.size, true))) {
    throw new ProvisionError("The provisioned engine did not pass integrity or executable checks at " + executablePath + ".");
  }
  if (process.platform !== "win32") {
    try {
      await access(executablePath, fsConstants.X_OK);
    } catch {
      throw new ProvisionError("The engine is not executable at " + executablePath + ". Check file permissions.");
    }
  }
  return { executablePath, engineVersion: expectedVersion, target, storeRoot, versionDirectory };
}

const ENGINE_FILENAME = process.platform === "win32" ? "pushshield.exe" : "pushshield";
const VERSION_PATTERN = /^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

function versionCore(name: string): [number, number, number] | undefined {
  const match = VERSION_PATTERN.exec(name);
  if (!match) return undefined;
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

function isOlderVersion(candidate: string, current: string): boolean {
  const a = versionCore(candidate);
  const b = versionCore(current);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] < b[i];
  }
  // Equal numeric cores are never pruned: a prerelease of the running version
  // may still be in use by another window.
  return false;
}

async function looksLikeEngineDirectory(directory: string): Promise<boolean> {
  try {
    const entry = await lstat(path.join(directory, ENGINE_FILENAME));
    return entry.isFile() && !entry.isSymbolicLink();
  } catch {
    return false;
  }
}

export async function pruneOldEngineVersions(storeRoot: string, currentVersion: string): Promise<void> {
  // Without a recognized current version there is no safe ordering, so prune
  // nothing rather than guessing.
  if (!versionCore(currentVersion)) return;
  let names: string[];
  try {
    names = await readdir(storeRoot);
  } catch {
    return;
  }
  for (const name of names) {
    if (name === currentVersion || name.includes("/") || name.includes("\\") || name.includes("\0")) continue;
    if (!isOlderVersion(name, currentVersion)) continue;
    const candidate = path.join(storeRoot, name);
    try {
      const stat = await lstat(candidate);
      if (!stat.isDirectory() || stat.isSymbolicLink()) continue;
      // Only remove directories that are recognizably PushShield engine stores.
      if (!(await looksLikeEngineDirectory(candidate))) continue;
      await rm(candidate, { recursive: true, force: true });
    } catch {
      // A stale engine directory is harmless; keep activation available.
    }
  }
}
