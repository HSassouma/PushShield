export type ResultState = "allowed" | "blocked" | "error";
export type Severity = "critical" | "high" | "medium" | "low";
export type Confidence = "certain" | "high" | "medium" | "low";

export interface Finding {
  id: string;
  ruleId: string;
  detector: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  description: string;
  file: string;
  line: number;
  column: number;
  endLine?: number;
  endColumn?: number;
  commit: string;
  maskedPreview: string | null;
  remediation: string;
  suppressed: boolean;
  suppressionReason: string | null;
}

export interface HookObject {
  path: string;
  state: "installed" | "updated" | "unchanged" | "removed" | "not-installed";
  managed: boolean;
  chainedHook: string | null;
  previousHookDetected: boolean;
  hooksPathSource: "default" | "core.hooksPath" | "worktree";
  warnings: string[];
}

export interface ErrorObject {
  code: string;
  message: string;
  details: string | null;
}

export interface Envelope {
  schemaVersion: string;
  tool: "pushshield";
  engineVersion: string;
  command: "scan" | "version" | "install-hook" | "uninstall-hook" | "config";
  result: ResultState;
  generatedAt: string;
  durationMs: number;
  error: ErrorObject | null;
  findings: Finding[];
  warnings: Array<{ code: string; message: string; file?: string; commit?: string }>;
  repository?: { root: string; gitDir: string; remote: string | null; branch: string | null; head: string | null };
  scan?: {
    mode: "hook" | "cli";
    strategy: "range" | "unreachable-from-remote" | "mixed";
    refs: Array<{ localRef: string; localOid: string; remoteRef: string; remoteOid: string; type: string; commitsResolved: number }>;
    commits: Array<{ sha: string; shortSha: string; date: string; filesChanged: number; addedLines: number }>;
    commitsScanned: number;
    filesInspected: number;
    addedLinesInspected: number;
    patchBytes: number;
    incomplete: boolean;
    truncated: boolean;
  };
  summary?: { critical: number; high: number; medium: number; low: number; total: number; blocking: number };
  policy?: { blockSeverities: Severity[]; minConfidence: Confidence; failClosed: boolean; blocked: boolean; blockReason: string | null; configSources: string[] };
  hook?: HookObject;
  build?: { commit: string; date: string; goVersion: string; platform: string };
  config?: { path: string; values: Record<string, string> };
}

export class ContractError extends Error {}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringField(value: unknown, field: string, allowEmpty = false): string {
  if (typeof value !== "string" || (!allowEmpty && value.length === 0)) {
    throw new ContractError("Invalid engine report: " + field + " must be a string.");
  }
  return value;
}

function nullableString(value: unknown, field: string): string | null {
  if (value !== null && typeof value !== "string") {
    throw new ContractError("Invalid engine report: " + field + " must be a string or null.");
  }
  return value;
}

function booleanField(value: unknown, field: string): boolean {
  if (typeof value !== "boolean") throw new ContractError("Invalid engine report: " + field + " must be a boolean.");
  return value;
}

function integer(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new ContractError("Invalid engine report: " + field + " must be a nonnegative integer.");
  }
  return value;
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[], field: string): T {
  if (typeof value !== "string" || !allowed.includes(value as T)) {
    throw new ContractError("Invalid engine report: unsupported " + field + ".");
  }
  return value as T;
}

function stringArray(value: unknown, field: string): string[] {
  if (!Array.isArray(value)) throw new ContractError("Invalid engine report: " + field + " must be an array.");
  return value.map((item, index) => stringField(item, field + "[" + index + "]"));
}

function validateFinding(value: unknown, index: number): void {
  const field = "findings[" + index + "]";
  if (!record(value)) throw new ContractError("Invalid engine report: " + field + " must be an object.");
  stringField(value.id, field + ".id");
  stringField(value.ruleId, field + ".ruleId");
  stringField(value.detector, field + ".detector");
  stringField(value.category, field + ".category");
  oneOf(value.severity, ["critical", "high", "medium", "low"], field + ".severity");
  oneOf(value.confidence, ["certain", "high", "medium", "low"], field + ".confidence");
  stringField(value.description, field + ".description");
  stringField(value.file, field + ".file");
  integer(value.line, field + ".line");
  integer(value.column, field + ".column");
  if (value.endLine !== undefined) integer(value.endLine, field + ".endLine");
  if (value.endColumn !== undefined) integer(value.endColumn, field + ".endColumn");
  stringField(value.commit, field + ".commit");
  nullableString(value.maskedPreview, field + ".maskedPreview");
  stringField(value.remediation, field + ".remediation");
  booleanField(value.suppressed, field + ".suppressed");
  nullableString(value.suppressionReason, field + ".suppressionReason");
}

function validateWarnings(value: unknown): void {
  if (!Array.isArray(value)) throw new ContractError("Invalid engine report: warnings must be an array.");
  value.forEach((warning, index) => {
    const field = "warnings[" + index + "]";
    if (!record(warning)) throw new ContractError("Invalid engine report: " + field + " must be an object.");
    stringField(warning.code, field + ".code");
    stringField(warning.message, field + ".message");
    if (warning.file !== undefined) stringField(warning.file, field + ".file");
    if (warning.commit !== undefined) stringField(warning.commit, field + ".commit");
  });
}

function validateError(value: unknown): void {
  if (!record(value)) throw new ContractError("Invalid engine report: error must be an object.");
  stringField(value.code, "error.code");
  stringField(value.message, "error.message");
  nullableString(value.details, "error.details");
}

function validateRepository(value: unknown): void {
  if (!record(value)) throw new ContractError("Invalid engine report: repository must be an object.");
  stringField(value.root, "repository.root");
  stringField(value.gitDir, "repository.gitDir");
  nullableString(value.remote, "repository.remote");
  nullableString(value.branch, "repository.branch");
  nullableString(value.head, "repository.head");
}

function validateScan(value: unknown): void {
  if (!record(value)) throw new ContractError("Invalid engine report: scan must be an object.");
  oneOf(value.mode, ["hook", "cli"], "scan.mode");
  oneOf(value.strategy, ["range", "unreachable-from-remote", "mixed"], "scan.strategy");
  if (!Array.isArray(value.refs) || !Array.isArray(value.commits)) {
    throw new ContractError("Invalid engine report: scan refs and commits must be arrays.");
  }
  value.refs.forEach((ref, index) => {
    const field = "scan.refs[" + index + "]";
    if (!record(ref)) throw new ContractError("Invalid engine report: " + field + " must be an object.");
    stringField(ref.localRef, field + ".localRef");
    stringField(ref.localOid, field + ".localOid");
    stringField(ref.remoteRef, field + ".remoteRef");
    stringField(ref.remoteOid, field + ".remoteOid");
    oneOf(ref.type, ["create", "update", "delete", "unknown"], field + ".type");
    integer(ref.commitsResolved, field + ".commitsResolved");
  });
  value.commits.forEach((commit, index) => {
    const field = "scan.commits[" + index + "]";
    if (!record(commit)) throw new ContractError("Invalid engine report: " + field + " must be an object.");
    stringField(commit.sha, field + ".sha");
    stringField(commit.shortSha, field + ".shortSha");
    stringField(commit.date, field + ".date", true);
    integer(commit.filesChanged, field + ".filesChanged");
    integer(commit.addedLines, field + ".addedLines");
  });
  for (const field of ["commitsScanned", "filesInspected", "addedLinesInspected", "patchBytes"] as const) {
    integer(value[field], "scan." + field);
  }
  booleanField(value.truncated, "scan.truncated");
  booleanField(value.incomplete, "scan.incomplete");
  if (!record(value.limits)) throw new ContractError("Invalid engine report: scan.limits must be an object.");
  for (const field of ["maxCommits", "maxPatchBytes", "maxFileBytes", "maxLineBytes"] as const) {
    integer(value.limits[field], "scan.limits." + field);
  }
}

function validateSummary(value: unknown): void {
  if (!record(value)) throw new ContractError("Invalid engine report: summary must be an object.");
  for (const field of ["critical", "high", "medium", "low", "total", "blocking"] as const) {
    integer(value[field], "summary." + field);
  }
}

function validatePolicy(value: unknown): void {
  if (!record(value)) throw new ContractError("Invalid engine report: policy must be an object.");
  if (!Array.isArray(value.blockSeverities)) throw new ContractError("Invalid engine report: policy.blockSeverities must be an array.");
  value.blockSeverities.forEach((severity) => oneOf(severity, ["critical", "high", "medium", "low"], "policy.blockSeverities"));
  oneOf(value.minConfidence, ["certain", "high", "medium", "low"], "policy.minConfidence");
  booleanField(value.failClosed, "policy.failClosed");
  booleanField(value.blocked, "policy.blocked");
  nullableString(value.blockReason, "policy.blockReason");
  stringArray(value.configSources, "policy.configSources");
  if (value.relaxations !== undefined && !Array.isArray(value.relaxations)) {
    throw new ContractError("Invalid engine report: policy.relaxations must be an array.");
  }
}

function validateHook(value: unknown): void {
  if (!record(value)) throw new ContractError("Invalid engine report: hook must be an object.");
  stringField(value.path, "hook.path");
  oneOf(value.state, ["installed", "updated", "unchanged", "removed", "not-installed"], "hook.state");
  booleanField(value.managed, "hook.managed");
  nullableString(value.chainedHook, "hook.chainedHook");
  booleanField(value.previousHookDetected, "hook.previousHookDetected");
  oneOf(value.hooksPathSource, ["default", "core.hooksPath", "worktree"], "hook.hooksPathSource");
  stringArray(value.warnings, "hook.warnings");
}

function validateConfig(value: unknown): void {
  if (!record(value)) throw new ContractError("Invalid engine report: config must be an object.");
  stringField(value.path, "config.path", true);
  if (!record(value.values)) throw new ContractError("Invalid engine report: config.values must be an object.");
  for (const [key, item] of Object.entries(value.values)) stringField(item, "config.values." + key, true);
}

export function parseEnvelope(input: unknown, expectedCommand?: Envelope["command"]): Envelope {
  if (!record(input)) throw new ContractError("Engine did not return a JSON object.");
  const schema = stringField(input.schemaVersion, "schemaVersion");
  if (!/^\d+\.\d+$/.test(schema) || Number(schema.split(".")[0]) !== 1) {
    throw new ContractError("Unsupported PushShield report schema " + schema + ". Update the extension.");
  }
  if (input.tool !== "pushshield") throw new ContractError("Engine report has an unknown tool name.");
  const command = oneOf(input.command, ["scan", "version", "install-hook", "uninstall-hook", "config"], "command");
  if (expectedCommand && command !== expectedCommand) throw new ContractError("Engine report command did not match the requested operation.");
  const result = oneOf(input.result, ["allowed", "blocked", "error"], "result");
  if (result === "blocked" && command !== "scan") throw new ContractError("Only a scan command can return a blocked result.");
  const engineVersion = stringField(input.engineVersion, "engineVersion");
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(engineVersion)) {
    throw new ContractError("Engine report version is not valid semantic-version text.");
  }
  const generatedAt = stringField(input.generatedAt, "generatedAt");
  if (!Number.isFinite(Date.parse(generatedAt))) throw new ContractError("Engine report generatedAt is not a valid date.");
  integer(input.durationMs, "durationMs");
  if (!Array.isArray(input.findings)) throw new ContractError("Invalid engine report: findings must be an array.");
  input.findings.forEach((finding, index) => validateFinding(finding, index));
  validateWarnings(input.warnings);
  if (!("error" in input)) throw new ContractError("Engine report is missing the required error field.");
  if (result === "error") {
    validateError(input.error);
  } else if (input.error !== null) {
    throw new ContractError("Only error results may contain an error object.");
  }

  if (command === "scan" && result !== "error") {
    validateRepository(input.repository);
    validateScan(input.scan);
    validateSummary(input.summary);
    validatePolicy(input.policy);
  } else if (command === "version" && result !== "error") {
    if (!record(input.build)) throw new ContractError("Version report is missing build metadata.");
    stringField(input.build.commit, "build.commit");
    stringField(input.build.date, "build.date", true);
    stringField(input.build.goVersion, "build.goVersion");
    stringField(input.build.platform, "build.platform");
  } else if ((command === "install-hook" || command === "uninstall-hook") && result !== "error") {
    validateHook(input.hook);
  } else if (command === "config" && result !== "error") {
    validateConfig(input.config);
  }
  return input as unknown as Envelope;
}
