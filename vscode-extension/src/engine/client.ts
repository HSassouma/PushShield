import { spawn } from "child_process";
import { Envelope, parseEnvelope } from "../model/report";

const MAX_STDOUT_BYTES = 16 * 1024 * 1024;
const MAX_STDERR_BYTES = 8 * 1024;
const MAX_STDERR_EXCERPT = 600;

export class EngineError extends Error {
  constructor(message: string, readonly code: string) {
    super(message);
  }
}

function sanitizedEnvironment(): NodeJS.ProcessEnv {
  const allow = new Set([
    "PATH", "PATHEXT", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
    "XDG_CONFIG_HOME", "XDG_DATA_HOME", "PUSHSHIELD_CONFIG", "TEMP", "TMP",
    "SYSTEMROOT", "WINDIR", "COMSPEC"
  ]);
  const env: NodeJS.ProcessEnv = {};
  for (const key of Object.keys(process.env)) {
    if (allow.has(key.toUpperCase())) env[key] = process.env[key];
  }
  env.GIT_TERMINAL_PROMPT = "0";
  env.GIT_OPTIONAL_LOCKS = "0";
  return env;
}

// summarizeStderr keeps diagnostics useful without letting the engine inject
// terminal control sequences or flood the error message.
function summarizeStderr(raw: string): string {
  const cleaned = raw.replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim();
  if (cleaned.length <= MAX_STDERR_EXCERPT) return cleaned;
  return cleaned.slice(0, MAX_STDERR_EXCERPT) + "…";
}

function terminateTree(pid: number | undefined, child: ReturnType<typeof spawn>): void {
  if (!pid) {
    child.kill("SIGKILL");
    return;
  }
  if (process.platform === "win32") {
    const systemRoot = process.env.SystemRoot || process.env.WINDIR || "C:\\Windows";
    const killer = spawn(systemRoot + "\\System32\\taskkill.exe", ["/PID", String(pid), "/T", "/F"], {
      shell: false,
      windowsHide: true,
      stdio: "ignore"
    });
    killer.on("error", () => child.kill("SIGKILL"));
  } else {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      child.kill("SIGKILL");
    }
  }
}

export interface EngineResult {
  envelope: Envelope;
  exitCode: number;
}

type SpawnFn = typeof spawn;

export class EngineClient {
  constructor(
    readonly executablePath: string,
    readonly timeoutMs: number,
    private readonly spawnImpl: SpawnFn = spawn
  ) {}

  invoke(args: string[], cwd: string, expectedCommand: Envelope["command"]): Promise<EngineResult> {
    return new Promise((resolve, reject) => {
      let child: ReturnType<typeof spawn>;
      try {
        child = this.spawnImpl(this.executablePath, ["--json", ...args], {
          cwd,
          env: sanitizedEnvironment(),
          shell: false,
          windowsHide: true,
          detached: process.platform !== "win32",
          stdio: ["ignore", "pipe", "pipe"]
        });
      } catch {
        reject(new EngineError("Could not start the bundled scanner.", "spawn"));
        return;
      }

      const chunks: Buffer[] = [];
      const stderrChunks: Buffer[] = [];
      let stderrBytes = 0;
      let received = 0;
      let settled = false;
      let timer: NodeJS.Timeout | undefined;
      const stderrExcerpt = (): string => summarizeStderr(Buffer.concat(stderrChunks).toString("utf8"));
      const withStderr = (message: string): string => {
        const detail = stderrExcerpt();
        return detail ? message + " Scanner stderr: " + detail : message;
      };
      const fail = (error: EngineError) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(error);
      };

      timer = setTimeout(() => {
        terminateTree(child.pid, child);
        fail(new EngineError(withStderr("Scan timed out after " + this.timeoutMs + " ms."), "timeout"));
      }, this.timeoutMs);

      child.stdout?.on("data", (chunk: Buffer) => {
        if (settled) return;
        received += chunk.length;
        if (received > MAX_STDOUT_BYTES) {
          terminateTree(child.pid, child);
          fail(new EngineError("The scanner report exceeded the 16 MB safety limit.", "output-too-large"));
          return;
        }
        chunks.push(chunk);
      });
      child.stderr?.on("data", (chunk: Buffer) => {
        if (stderrBytes >= MAX_STDERR_BYTES) return;
        const remaining = MAX_STDERR_BYTES - stderrBytes;
        const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
        stderrChunks.push(slice);
        stderrBytes += slice.length;
      });
      child.once("error", (err) => {
        const detail = err instanceof Error && err.message ? " " + err.message : "";
        fail(new EngineError(withStderr("Could not start the bundled scanner." + detail), "spawn"));
      });
      child.once("close", (code) => {
        if (settled) return;
        clearTimeout(timer);
        const stdout = Buffer.concat(chunks).toString("utf8").trim();
        let parsed: unknown;
        try {
          parsed = JSON.parse(stdout);
        } catch {
          settled = true;
          reject(new EngineError(withStderr("The scanner returned invalid JSON (exit " + String(code) + ")."), "invalid-json"));
          return;
        }
        try {
          const envelope = parseEnvelope(parsed, expectedCommand);
          settled = true;
          resolve({ envelope, exitCode: code === null ? 10 : code });
        } catch (err) {
          settled = true;
          const message = err instanceof Error ? err.message : "The scanner report is invalid.";
          reject(new EngineError(withStderr(message), "invalid-report"));
        }
      });
    });
  }
}
