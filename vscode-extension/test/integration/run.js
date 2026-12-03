// Extension Host integration test. Loaded by VS Code via --extensionTestsPath.
// It exercises the real activation path, bundled-engine provisioning, SHA-256
// verification, scan/diagnostics, finding navigation and consent-driven hook
// installation. Run through test/integration/launch.mjs.
const assert = require("assert");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const vscode = require("vscode");

const notifications = [];

function record(kind, message) {
  notifications.push({ kind, message: String(message) });
}

// VS Code passes notification buttons as trailing arguments (strings or
// MessageItems), not inside the message. A harness that inspects only the
// message can never "click" a button, so consent would silently never happen.
function pickButton(args, wanted) {
  for (const arg of args.slice(1)) {
    const candidates = Array.isArray(arg) ? arg : [arg];
    for (const item of candidates) {
      const label = typeof item === "string" ? item : item && typeof item.title === "string" ? item.title : undefined;
      if (label && new RegExp(wanted, "i").test(label)) return item;
    }
  }
  return undefined;
}

function patchWindowMethod(name, impl) {
  try {
    vscode.window[name] = impl;
    return typeof vscode.window[name] === "function";
  } catch {
    return false;
  }
}

async function waitFor(label, fn, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    try {
      last = await fn();
      if (last) return last;
    } catch (err) {
      last = err;
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error("timed out waiting for " + label + (last ? " (last: " + String(last) + ")" : ""));
}

function sha256(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

async function main() {
  const repo = process.env.PUSHSHIELD_TEST_REPO;
  assert(repo, "PUSHSHIELD_TEST_REPO is required");
  const expectCorrupt = process.env.PUSHSHIELD_TEST_CORRUPT === "1";

  const patchedInfo = patchWindowMethod("showInformationMessage", async (message, ...rest) => {
    record("info", message);
    const text = String(message);
    if (/hook|protection|install/i.test(text)) {
      return pickButton([message, ...rest], "enable|disable|continue") ;
    }
    return undefined;
  });
  const patchedError = patchWindowMethod("showErrorMessage", async (message) => {
    record("error", message);
    return undefined;
  });
  patchWindowMethod("showWarningMessage", async (message) => {
    record("warning", message);
    return undefined;
  });
  assert(patchedInfo && patchedError, "cannot intercept VS Code notifications");

  const extension = vscode.extensions.getExtension("pushshield.pushshield");
  assert(extension, "PushShield extension is not registered in the Extension Host");
  assert(vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders.length === 1, "test workspace is missing");
  await extension.activate();

  const version = String(extension.packageJSON.version);
  const storeExe = path.join(process.env.LOCALAPPDATA, "pushshield", "engine", version, "pushshield.exe");
  const manifestPath = path.join(extension.extensionPath, "engine", "manifest.json");

  if (expectCorrupt) {
    // A corrupted bundled engine must fail closed: it is never written to the
    // store, never reported as installed, and never installs a hook that would
    // give a false sense of protection. Commands must stay responsive instead
    // of hanging or crashing the extension host.
    const hookPath = path.join(repo, ".git", "hooks", "pre-push");
    const commands = await vscode.commands.getCommands(true);
    for (const command of ["pushshield.scan", "pushshield.showLastReport", "pushshield.enableProtection"]) {
      assert(commands.includes(command), command + " is not registered after a corrupt-engine failure");
    }
    await vscode.commands.executeCommand("pushshield.scan");
    assert(!fs.existsSync(storeExe), "a corrupted engine must not be written to the store");
    assert(!fs.existsSync(hookPath), "a corrupted engine must not install a pre-push hook");
    await vscode.commands.executeCommand("pushshield.showLastReport");
    console.log("corrupt-engine handling: no store copy, no hook, commands responsive");
    return;
  }

  await waitFor("engine provisioning", () => fs.existsSync(storeExe), 30000);
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const entry = manifest.targets["win32-x64"];
  assert(entry, "manifest has no win32-x64 entry");
  assert.strictEqual(fs.statSync(storeExe).size, entry.size, "provisioned engine size differs from manifest");
  assert.strictEqual(sha256(storeExe), entry.sha256, "provisioned engine SHA-256 differs from manifest");
  console.log("activation + provisioning + SHA-256: OK");

  // The activation prompt may already have installed the hook; invoking the
  // command again exercises the consent dialog path deterministically.
  await vscode.commands.executeCommand("pushshield.enableProtection");
  const hookPath = path.join(repo, ".git", "hooks", "pre-push");
  await waitFor("managed hook install", () => fs.existsSync(hookPath), 20000);
  const hook = fs.readFileSync(hookPath, "utf8");
  assert(/pushshield/i.test(hook), "installed hook does not reference PushShield");
  console.log("consent-driven hook install: OK");

  await vscode.commands.executeCommand("pushshield.scan");
  const diagnostic = await waitFor("PushShield diagnostics", () => {
    for (const [uri, diagnostics] of vscode.languages.getDiagnostics()) {
      if (!uri.fsPath.endsWith("leak.env")) continue;
      const hit = diagnostics.find((d) => d.source === "PushShield");
      if (hit) return hit;
    }
    return undefined;
  }, 30000);
  assert(/AWS|access key|credential/i.test(diagnostic.message), "unexpected diagnostic: " + diagnostic.message);
  console.log("scan + findings display: OK (" + diagnostic.code + ")");

  const finding = {
    id: "host-test",
    ruleId: "aws-access-key-id",
    detector: "pattern+context",
    category: "cloud-credentials",
    severity: "high",
    confidence: "certain",
    description: "AWS access key ID added in this commit.",
    file: "leak.env",
    line: 1,
    column: 1,
    commit: "0".repeat(40),
    remediation: "Rotate the key.",
    suppressed: false
  };
  await vscode.commands.executeCommand("pushshield.openFinding", finding);
  const editor = await waitFor("finding navigation", () => {
    const active = vscode.window.activeTextEditor;
    return active && active.document.uri.fsPath.endsWith("leak.env") ? active : undefined;
  }, 15000);
  assert.strictEqual(editor.selection.active.line, 0, "finding did not navigate to line 1");
  console.log("finding navigation: OK");

  await vscode.commands.executeCommand("pushshield.showLastReport");
  console.log("last-report command: OK");

  // Missing engine at runtime must surface an error, not a silent pass.
  const before = notifications.length;
  fs.rmSync(storeExe, { force: true });
  await vscode.commands.executeCommand("pushshield.scan");
  await waitFor("missing-engine error notification", () =>
    notifications.slice(before).some((n) => n.kind === "error"), 20000);
  console.log("missing-engine handling: OK");

  await vscode.commands.executeCommand("pushshield.disableProtection");
  await waitFor("managed hook removal", () => !fs.existsSync(hookPath), 20000);
  console.log("consent-driven hook removal: OK");
}

module.exports = {
  async run() {
    try {
      await main();
    } catch (err) {
      // Surface what the extension actually reported: a bare timeout hides
      // whether the message was missing, mistargeted, or misworded.
      console.error("notifications seen: " + JSON.stringify(notifications, null, 2));
      throw err;
    }
  }
};
