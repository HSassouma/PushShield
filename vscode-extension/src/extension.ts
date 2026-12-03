import * as vscode from "vscode";
import { readFile, stat } from "fs/promises";
import * as path from "path";
import { EngineClient, EngineError } from "./engine/client";
import { EngineInstallation, pruneOldEngineVersions, provisionEngine, ProvisionError } from "./engine/provision";
import { FindingsTreeProvider, FindingTreeNode } from "./findingsTree";
import { Envelope, Finding, parseEnvelope } from "./model/report";
import { PushShieldLog } from "./log";
import { discoverRepository, RepositoryInfo, safeFindingUri } from "./workspace";

const REPORT_LIMIT = 16 * 1024 * 1024;

function goPlatformId(): string {
  const operatingSystem = process.platform === "win32" ? "windows" : process.platform;
  const architecture = process.arch === "x64" ? "amd64" : process.arch;
  return operatingSystem + "/" + architecture;
}

export function activate(context: vscode.ExtensionContext): void {
  const log = new PushShieldLog();
  const provider = new FindingsTreeProvider();
  const diagnostics = vscode.languages.createDiagnosticCollection("pushshield");
  const tree = vscode.window.createTreeView("pushshield.findings", { treeDataProvider: provider, showCollapseAll: true });
  const status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 20);
  let repository: RepositoryInfo | undefined;
  let installation: EngineInstallation | undefined;
  let engine: EngineClient | undefined;
  let latest: Envelope | undefined;
  let unavailable: string | undefined;
  let generation = 0;
  // Commands must not run half-way through activation: that produced spurious
  // "scanner unavailable" errors while the engine was still being verified.
  let initializing: Promise<void> = Promise.resolve();

  const setStatus = (label: string, tooltip: string, command?: string): void => {
    status.text = "$(shield) PushShield: " + label;
    status.tooltip = tooltip;
    status.command = command || "pushshield.scan";
    status.show();
  };

  const displayFindings = async (envelope: Envelope): Promise<void> => {
    latest = envelope;
    const configured = vscode.workspace.getConfiguration("pushshield").get<string[]>("blockOnSeverities", ["critical", "high", "medium", "low"]);
    provider.setFindings(envelope.findings, configured);
    diagnostics.clear();
    if (!vscode.workspace.getConfiguration("pushshield").get<boolean>("showInlineDiagnostics", true)) return;
    const rootPath = envelope.repository?.root || repository?.root;
    if (!rootPath) return;
    const grouped = new Map<string, vscode.Diagnostic[]>();
    for (const finding of envelope.findings) {
      const uri = await safeFindingUri(rootPath, finding);
      if (!uri) continue;
      const startLine = Math.max(0, finding.line - 1);
      const startColumn = Math.max(0, finding.column - 1);
      const endLine = finding.endLine === undefined ? startLine : Math.max(startLine, finding.endLine - 1);
      const endColumn = finding.endColumn === undefined ? startColumn + 1 : Math.max(0, finding.endColumn - 1);
      const range = new vscode.Range(startLine, startColumn, endLine, endColumn);
      const severity = finding.suppressed
        ? vscode.DiagnosticSeverity.Information
        : finding.severity === "critical" || finding.severity === "high"
          ? vscode.DiagnosticSeverity.Error
          : finding.severity === "medium"
            ? vscode.DiagnosticSeverity.Warning
            : vscode.DiagnosticSeverity.Information;
      const preview = finding.maskedPreview ? " · " + finding.maskedPreview : "";
      const note = finding.suppressed && finding.suppressionReason ? " · Suppressed: " + finding.suppressionReason : "";
      const diagnostic = new vscode.Diagnostic(range, finding.description + preview + note, severity);
      diagnostic.source = "PushShield";
      diagnostic.code = finding.ruleId;
      const entries = grouped.get(uri.toString()) || [];
      entries.push(diagnostic);
      grouped.set(uri.toString(), entries);
    }
    for (const [key, entries] of grouped) {
      diagnostics.set(vscode.Uri.parse(key), entries);
    }
  };

  const showEngineError = (operation: string, envelope: Envelope): void => {
    const error = envelope.error;
    if (!error) {
      vscode.window.showErrorMessage("PushShield could not " + operation + ".");
      return;
    }
    log.failure(operation, error.code);
    const details = error.details ? " " + error.details : "";
    vscode.window.showErrorMessage("PushShield " + error.code + ": " + error.message + details);
  };

  const tryClient = (): { client: EngineClient; repo: RepositoryInfo; install: EngineInstallation } | undefined => {
    if (!engine || !repository || !installation) return undefined;
    return { client: engine, repo: repository, install: installation };
  };

  // requireClient is the single place that reports an unavailable scanner, so
  // callers cannot stack duplicate "scanner unavailable" dialogs.
  const readyClient = async (): Promise<{ client: EngineClient; repo: RepositoryInfo; install: EngineInstallation } | undefined> => {
    // Check first so activation-time commands cannot await their own
    // initialization promise.
    const current = tryClient();
    if (current) return current;
    await initializing;
    return tryClient();
  };

  const requireClient = (): { client: EngineClient; repo: RepositoryInfo; install: EngineInstallation } | undefined => {
    const current = tryClient();
    if (!current) {
      // Keep the provisioning failure visible: a generic message hides whether
      // the engine is missing, corrupt, or built for another platform.
      const reason = unavailable ? ": " + unavailable : ". Reopen the workspace or reinstall the extension.";
      vscode.window.showErrorMessage("PushShield scanner is unavailable" + reason);
    }
    return current;
  };

  // recoverClient re-provisions from the verified bundle when the store copy
  // was deleted or corrupted. Without it, a missing engine would trap the user
  // with an installed hook that blocks every push and cannot be disabled from
  // the extension.
  const recoverClient = async (): Promise<{ client: EngineClient; repo: RepositoryInfo; install: EngineInstallation } | undefined> => {
    const current = tryClient();
    if (current) {
      // The cached installation is only trustworthy while its verified copy is
      // still on disk; a deleted or quarantined engine must be re-provisioned.
      try {
        await stat(current.install.executablePath);
        return current;
      } catch {
        engine = undefined;
        installation = undefined;
      }
    }
    if (!repository) return undefined;
    try {
      const installed = await provisionEngine(context.extensionPath, String(context.extension.packageJSON.version));
      const client = new EngineClient(installed.executablePath, vscode.workspace.getConfiguration("pushshield").get<number>("scanTimeoutMs", 60000));
      const versionResult = await client.invoke(["version"], repository.root, "version");
      if (versionResult.exitCode !== 0 || versionResult.envelope.result !== "allowed" ||
          versionResult.envelope.engineVersion !== installed.engineVersion) {
        throw new ProvisionError("The re-provisioned engine version does not match this extension. Reinstall PushShield.");
      }
      installation = installed;
      engine = client;
      unavailable = undefined;
      log.info("re-provisioned the bundled engine from its verified copy");
      return { client, repo: repository, install: installed };
    } catch (err) {
      unavailable = err instanceof Error ? err.message : "Unknown engine provisioning failure.";
      log.failure("re-provision the bundled engine", err instanceof EngineError ? err.code : "provision");
      return undefined;
    }
  };

  const invokeWith = async (
    current: { client: EngineClient; repo: RepositoryInfo; install: EngineInstallation },
    args: string[],
    expected: Envelope["command"],
    operation: string
  ): Promise<Envelope | undefined> => {
    try {
      const result = await current.client.invoke(args, current.repo.root, expected);
      if (result.envelope.engineVersion !== current.install.engineVersion) {
        throw new EngineError("The scanner version does not match the verified package. Reinstall PushShield.", "version-mismatch");
      }
      if (result.envelope.result === "error") {
        showEngineError(operation, result.envelope);
        return undefined;
      }
      if (expected === "scan") {
        const expectedExit = result.envelope.result === "blocked" ? 1 : 0;
        if (result.exitCode !== expectedExit) {
          throw new EngineError("The scanner returned inconsistent scan status.", "exit-code-mismatch");
        }
      }
      if (expected !== "scan" && result.exitCode !== 0) {
        throw new EngineError("The scanner command failed with exit " + result.exitCode + ".", "exit-code-mismatch");
      }
      return result.envelope;
    } catch (err) {
      const code = err instanceof EngineError ? err.code : "engine";
      log.failure(operation, code);
      const message = err instanceof Error ? err.message : "The scanner command failed.";
      vscode.window.showErrorMessage("PushShield: " + message);
      return undefined;
    }
  };

  const updateFromLastReport = async (): Promise<Envelope | undefined> => {
    if (!repository) return undefined;
    const reportPath = path.join(repository.gitDir, "pushshield", "last-report.json");
    try {
      const info = await stat(reportPath);
      if (info.size > REPORT_LIMIT) throw new Error("report exceeds size limit");
      const parsed: unknown = JSON.parse(await readFile(reportPath, "utf8"));
      const envelope = parseEnvelope(parsed, "scan");
      await displayFindings(envelope);
      return envelope;
    } catch {
      return undefined;
    }
  };

  const chooseFinding = async (candidate?: Finding | FindingTreeNode): Promise<Finding | undefined> => {
    if (candidate && "kind" in candidate) {
      return candidate.kind === "finding" ? candidate.finding : undefined;
    }
    if (candidate && "id" in candidate && "file" in candidate) return candidate as Finding;
    const choices = (latest?.findings || []).map((finding) => ({
      label: finding.severity.toUpperCase() + " · " + finding.description,
      description: finding.file + ":" + finding.line + " · " + finding.ruleId,
      finding
    }));
    const selected = await vscode.window.showQuickPick(choices, { placeHolder: "Choose a PushShield finding" });
    return selected?.finding;
  };

  const openFinding = async (candidate?: Finding | FindingTreeNode): Promise<void> => {
    const finding = await chooseFinding(candidate);
    if (!finding || !repository) return;
    const uri = await safeFindingUri(repository.root, finding);
    if (!uri) {
      vscode.window.showWarningMessage("PushShield cannot open this path because it is outside the repository or no longer exists.");
      return;
    }
    try {
      const document = await vscode.workspace.openTextDocument(uri);
      const editor = await vscode.window.showTextDocument(document);
      const line = Math.min(Math.max(0, finding.line - 1), Math.max(0, document.lineCount - 1));
      const column = Math.max(0, finding.column - 1);
      const position = new vscode.Position(line, Math.min(column, document.lineAt(line).text.length));
      editor.selection = new vscode.Selection(position, position);
      editor.revealRange(new vscode.Range(position, position), vscode.TextEditorRevealType.InCenter);
    } catch {
      vscode.window.showWarningMessage("PushShield could not open the finding in the current working tree.");
    }
  };

  const enableProtection = async (alreadyConfirmed = false): Promise<void> => {
    const current = (await readyClient()) || requireClient();
    if (!current) return;
    if (!alreadyConfirmed) {
      const choice = await vscode.window.showInformationMessage(
        "Install PushShield's managed pre-push hook in " + current.repo.root + "? Existing pre-push hooks are preserved and run first.",
        { modal: true, detail: "PushShield will inspect outgoing commits locally and block pushes when its policy finds a credential or cannot complete a trustworthy scan." },
        "Enable protection"
      );
      if (choice !== "Enable protection") return;
    }

    let args = ["install-hook", "--engine", current.install.executablePath];
    let result: Awaited<ReturnType<EngineClient["invoke"]>>;
    try {
      result = await current.client.invoke(args, current.repo.root, "install-hook");
    } catch (err) {
      const code = err instanceof EngineError ? err.code : "engine";
      log.failure("install the pre-push hook", code);
      vscode.window.showErrorMessage(err instanceof Error ? "PushShield: " + err.message : "PushShield could not install the pre-push hook.");
      return;
    }
    if (result.envelope.result === "error" && result.envelope.error?.code === "E_HOOK_UNSAFE_PATH") {
      const hookDirectory = current.repo.hooksDir;
      const allow = await vscode.window.showInformationMessage(
        "Git is configured to keep hooks outside this repository.",
        { modal: true, detail: "PushShield would write the managed hook to " + hookDirectory + ". Continue only if you trust this configured directory." },
        "Use configured hooks directory"
      );
      if (allow !== "Use configured hooks directory") return;
      args = ["install-hook", "--engine", current.install.executablePath, "--hook-path", hookDirectory];
      try {
        result = await current.client.invoke(args, current.repo.root, "install-hook");
      } catch (err) {
        const code = err instanceof EngineError ? err.code : "engine";
        log.failure("install the pre-push hook", code);
        vscode.window.showErrorMessage(err instanceof Error ? "PushShield: " + err.message : "PushShield could not install the pre-push hook.");
        return;
      }
    }
    if (result.envelope.result === "error") {
      showEngineError("install the pre-push hook", result.envelope);
      return;
    }
    if (result.exitCode !== 0 || !result.envelope.hook) {
      vscode.window.showErrorMessage("PushShield did not install the pre-push hook.");
      return;
    }
    const hook = result.envelope.hook;
    setStatus("Ready", "Managed pre-push hook is " + hook.state + " at " + hook.path + ".");
    log.info("managed pre-push hook " + hook.state);
    vscode.window.showInformationMessage("PushShield protection is enabled.");
    await pruneOldEngineVersions(current.install.storeRoot, current.install.engineVersion);
  };

  const disableProtection = async (): Promise<void> => {
    await initializing;
    const current = (await recoverClient()) || requireClient();
    if (!current) return;
    const choice = await vscode.window.showInformationMessage(
      "Remove the PushShield-managed pre-push hook from " + current.repo.root + "?",
      { modal: true, detail: "Any pre-existing hook chained by PushShield will be restored." },
      "Disable protection"
    );
    if (choice !== "Disable protection") return;
    const result = await invokeWith(current, ["uninstall-hook"], "uninstall-hook", "remove the pre-push hook");
    if (!result) return;
    if (!result.hook) {
      vscode.window.showErrorMessage("PushShield did not return hook state.");
      return;
    }
    setStatus("Setup required", "Protection is disabled. Run PushShield: Enable Protection to reinstall the hook.");
    vscode.window.showInformationMessage("PushShield protection is disabled.");
  };

  const scanOutgoing = async (): Promise<void> => {
    const current = (await readyClient()) || requireClient();
    if (!current) return;
    setStatus("Scanning…", "Scanning the commits that would be pushed.");
    const envelope = await invokeWith(current, ["scan"], "scan", "scan outgoing changes");
    if (!envelope) {
      setStatus("Ready", "Scanner is available. Run a scan to check outgoing commits.");
      return;
    }
    await displayFindings(envelope);
    const count = envelope.summary?.total || 0;
    const blocking = envelope.summary?.blocking || 0;
    if (envelope.result === "blocked") {
      setStatus("Blocked (" + blocking + ")", "The Go policy blocked this push.", "pushshield.showLastReport");
      vscode.window.showWarningMessage("PushShield found " + blocking + " blocking finding(s). Review the PushShield findings view.");
    } else {
      setStatus(count > 0 ? "Findings (" + count + ")" : "Ready", count > 0 ? "Review the findings view." : "No blocking findings were found.");
      vscode.window.showInformationMessage(count > 0 ? "PushShield scan completed with " + count + " finding(s)." : "PushShield scan completed with no findings.");
    }
    for (const warning of envelope.warnings) log.warning(warning.code + ": " + warning.message);
  };

  const showLastReport = async (): Promise<void> => {
    if (!repository) {
      vscode.window.showWarningMessage("PushShield has not found a Git repository in the current workspace.");
      return;
    }
    const report = await updateFromLastReport();
    if (!report) {
      vscode.window.showInformationMessage("No valid PushShield scan report is available for this repository.");
      return;
    }
    const count = report.summary?.total || 0;
    setStatus(count > 0 ? "Findings (" + count + ")" : "Ready", "Showing the most recent PushShield scan report.");
  };

  const copyRemediation = async (candidate?: Finding | FindingTreeNode): Promise<void> => {
    const finding = await chooseFinding(candidate);
    if (!finding) return;
    await vscode.env.clipboard.writeText(finding.remediation);
    vscode.window.showInformationMessage("Finding remediation copied.");
  };

  const initializeWorkspace = async (): Promise<void> => {
    const token = ++generation;
    repository = undefined;
    installation = undefined;
    engine = undefined;
    latest = undefined;
    unavailable = undefined;
    diagnostics.clear();
    provider.setFindings([], ["critical", "high", "medium", "low"]);
    if (!vscode.workspace.isTrusted) {
      setStatus("Workspace Restricted", "Trust this workspace before PushShield can inspect Git data.");
      log.warning("workspace trust is required; scanning and hook setup are disabled");
      return;
    }
    const folder = vscode.workspace.workspaceFolders?.[0];
    if (!folder) {
      setStatus("No Workspace", "Open a Git repository to use PushShield.");
      return;
    }
    setStatus("Checking…", "Locating the repository and verifying the bundled engine.");
    const repo = await discoverRepository(folder.uri.fsPath);
    if (token !== generation) return;
    if (!repo) {
      setStatus("No Repository", "Open a folder inside a Git repository.");
      return;
    }
    repository = repo;
    const version = String(context.extension.packageJSON.version);
    try {
      const installed = await provisionEngine(context.extensionPath, version);
      if (token !== generation) return;
      const client = new EngineClient(installed.executablePath, vscode.workspace.getConfiguration("pushshield").get<number>("scanTimeoutMs", 60000));
      const versionResult = await client.invoke(["version"], repo.root, "version");
      if (token !== generation) return;
      if (versionResult.exitCode !== 0 || versionResult.envelope.result !== "allowed" ||
          versionResult.envelope.engineVersion !== installed.engineVersion ||
          versionResult.envelope.build?.platform !== goPlatformId()) {
        throw new ProvisionError("The provisioned engine version or platform does not match this extension. Reinstall PushShield.");
      }
      installation = installed;
      engine = client;
      log.info("verified bundled engine for " + installed.target);

      const statusResult = await client.invoke(["hook", "status"], repo.root, "install-hook");
      if (token !== generation) return;
      if (statusResult.envelope.result === "error" || !statusResult.envelope.hook) {
        setStatus("Hook Needs Attention", "PushShield could not read the managed hook state. See the Output panel.");
        showEngineError("read hook status", statusResult.envelope);
        return;
      }
      const hook = statusResult.envelope.hook;
      let canPrune = !hook.managed;
      if (hook.managed && hook.state === "installed") {
        const refresh = vscode.workspace.getConfiguration("pushshield").get<boolean>("refreshHookOnUpdate", true);
        if (refresh) {
          const hookDirectory = path.dirname(hook.path);
          const args = ["install-hook", "--engine", installed.executablePath];
          const outsideRepo = path.relative(repo.root, hookDirectory).startsWith("..") || path.isAbsolute(path.relative(repo.root, hookDirectory));
          if (outsideRepo) args.push("--hook-path", hookDirectory);
          const refreshed = await client.invoke(args, repo.root, "install-hook");
          if (token !== generation) return;
          if (refreshed.envelope.result === "error") {
            setStatus("Hook Needs Attention", "The existing managed hook needs review. See the Output panel.");
            showEngineError("refresh the managed hook", refreshed.envelope);
            return;
          }
          canPrune = true;
          log.info("refreshed managed pre-push hook after engine verification");
        } else {
          canPrune = false;
        }
      }
      if (canPrune) await pruneOldEngineVersions(installed.storeRoot, installed.engineVersion);
      const previousReport = await updateFromLastReport();
      if (token !== generation) return;
      if (hook.managed && hook.state === "installed") {
        setStatus(previousReport && previousReport.findings.length > 0 ? "Findings (" + previousReport.findings.length + ")" : "Ready",
          "Managed pre-push hook is installed at " + hook.path + ".");
      } else {
        setStatus("Setup required", "PushShield is ready. Enable protection to install the managed pre-push hook.");
        const key = "setupPrompted:" + repo.root;
        if (!context.workspaceState.get<boolean>(key)) {
          await context.workspaceState.update(key, true);
          const answer = await vscode.window.showInformationMessage(
            "PushShield is ready, but Git pushes are not protected yet. Enabling protection installs a managed pre-push hook and preserves existing hooks.",
            "Enable protection"
          );
          if (answer === "Enable protection" && token === generation) await enableProtection(true);
        }
      }
    } catch (err) {
      if (token !== generation) return;
      const message = err instanceof Error ? err.message : "Unknown engine provisioning failure.";
      const code = err instanceof EngineError ? err.code : err instanceof ProvisionError ? "provision" : "activation";
      log.failure("engine provisioning", code);
      unavailable = message;
      setStatus("Scanner unavailable", message);
      vscode.window.showErrorMessage("PushShield scanner unavailable: " + message);
    }
  };

  context.subscriptions.push(
    log, provider, diagnostics, tree, status,
    vscode.commands.registerCommand("pushshield.scan", scanOutgoing),
    vscode.commands.registerCommand("pushshield.showLastReport", showLastReport),
    vscode.commands.registerCommand("pushshield.enableProtection", () => enableProtection(false)),
    vscode.commands.registerCommand("pushshield.disableProtection", disableProtection),
    vscode.commands.registerCommand("pushshield.openFinding", openFinding),
    vscode.commands.registerCommand("pushshield.copyRemediation", copyRemediation),
    vscode.commands.registerCommand("pushshield.showOutput", () => log.show()),
    vscode.workspace.onDidGrantWorkspaceTrust(() => { initializing = initializeWorkspace(); }),
    vscode.workspace.onDidChangeWorkspaceFolders(() => { initializing = initializeWorkspace(); }),
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (!event.affectsConfiguration("pushshield")) return;
      provider.setFindings(latest?.findings || [], vscode.workspace.getConfiguration("pushshield").get<string[]>("blockOnSeverities", ["critical", "high", "medium", "low"]));
      if (latest) void displayFindings(latest);
      const timeout = vscode.workspace.getConfiguration("pushshield").get<number>("scanTimeoutMs", 60000);
      if (installation && repository) engine = new EngineClient(installation.executablePath, timeout);
    })
  );

  initializing = initializeWorkspace();
}

export function deactivate(): void {}
