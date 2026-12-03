// Launches the real VS Code Extension Development Host (not a download) and
// runs test/integration/run.js inside it. Two hosts are started: one against
// the normal extension, one against a copy whose bundled engine is corrupted.
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const extensionRoot = path.resolve(here, "..", "..");
const runner = path.join(here, "run.js");
const vscodeExe = process.env.PUSHSHIELD_VSCODE ||
  path.join(process.env.LOCALAPPDATA || "", "Programs", "Microsoft VS Code", "Code.exe");

if (!fs.existsSync(vscodeExe)) {
  console.error("VS Code not found at " + vscodeExe + "; set PUSHSHIELD_VSCODE");
  process.exit(1);
}

const root = fs.mkdtempSync(path.join(os.tmpdir(), "pushshield-host-"));
const repo = path.join(root, "repo");
const bare = path.join(root, "remote.git");

function git(cwd, ...args) {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    env: { ...process.env, GIT_TERMINAL_PROMPT: "0", GIT_CONFIG_NOSYSTEM: "1" }
  }).trim();
}

fs.mkdirSync(repo, { recursive: true });
git(root, "init", "--bare", "-b", "main", bare);
git(root, "clone", bare, repo);
git(repo, "config", "user.email", "host@example.com");
git(repo, "config", "user.name", "host");
git(repo, "config", "commit.gpgsign", "false");
fs.writeFileSync(path.join(repo, "README.md"), "clean\n");
git(repo, "add", "-A");
git(repo, "commit", "-m", "initial");
git(repo, "push", "-u", "origin", "main");
fs.writeFileSync(path.join(repo, "leak.env"), "AWS_ACCESS_KEY_ID=AKIAQ7Z2M4X9B6N8V3KL\n");
git(repo, "add", "-A");
git(repo, "commit", "-m", "leak");

function runHost(label, extensionPath, corrupt) {
  const profile = path.join(root, label);
  const userData = path.join(profile, "user-data");
  const extensions = path.join(profile, "extensions");
  const localAppData = path.join(profile, "local-app-data");
  fs.mkdirSync(userData, { recursive: true });
  fs.mkdirSync(extensions, { recursive: true });
  fs.mkdirSync(localAppData, { recursive: true });

  return new Promise((resolve) => {
    const child = spawn(vscodeExe, [
      "--extensionDevelopmentPath=" + extensionPath,
      "--extensionTestsPath=" + runner,
      "--user-data-dir=" + userData,
      "--extensions-dir=" + extensions,
      "--disable-workspace-trust",
      "--skip-welcome",
      "--skip-release-notes",
      "--disable-telemetry",
      "--disable-gpu",
      repo
    ], {
      env: {
        ...process.env,
        LOCALAPPDATA: localAppData,
        APPDATA: path.join(profile, "app-data"),
        PUSHSHIELD_TEST_REPO: repo,
        PUSHSHIELD_TEST_CORRUPT: corrupt ? "1" : "0"
      },
      stdio: "inherit",
      windowsHide: true
    });
    const timer = setTimeout(() => {
      console.error(label + ": timed out after 180s");
      child.kill();
    }, 180000);
    child.on("exit", (code) => {
      clearTimeout(timer);
      resolve(code ?? 1);
    });
  });
}

function corruptCopy() {
  const copy = path.join(root, "ext-corrupt");
  fs.mkdirSync(path.join(copy, "engine", "win32-x64"), { recursive: true });
  fs.mkdirSync(path.join(copy, "dist"), { recursive: true });
  for (const name of ["package.json", "README.md", "LICENSE"]) {
    const from = path.join(extensionRoot, name);
    if (fs.existsSync(from)) fs.copyFileSync(from, path.join(copy, name));
  }
  fs.cpSync(path.join(extensionRoot, "dist"), path.join(copy, "dist"), { recursive: true });
  fs.copyFileSync(path.join(extensionRoot, "engine", "manifest.json"), path.join(copy, "engine", "manifest.json"));
  fs.writeFileSync(path.join(copy, "engine", "win32-x64", "pushshield.exe"), "corrupted");
  return copy;
}

const only = process.env.PUSHSHIELD_ONLY;
let failed = false;
for (const [label, extensionPath, corrupt] of [
  ["normal", extensionRoot, false],
  ["corrupt", corruptCopy(), true]
]) {
  if (only && only !== label) continue;
  console.log("\n=== Extension Host: " + label + " ===");
  const code = await runHost(label, extensionPath, corrupt);
  if (code !== 0) {
    console.error(label + " host exited with " + code);
    failed = true;
  }
}
console.log("\nArtifacts: " + root);
process.exit(failed ? 1 : 0);
