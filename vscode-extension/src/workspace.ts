import { spawn } from "child_process";
import { realpath } from "fs/promises";
import * as path from "path";
import * as vscode from "vscode";
import { Finding } from "./model/report";

export interface RepositoryInfo {
  root: string;
  gitDir: string;
  hooksDir: string;
}

function gitEnvironment(): NodeJS.ProcessEnv {
  const permitted = new Set(["PATH", "PATHEXT", "HOME", "USERPROFILE", "APPDATA", "SYSTEMROOT", "WINDIR", "COMSPEC"]);
  const env: NodeJS.ProcessEnv = {};
  for (const key of Object.keys(process.env)) {
    if (permitted.has(key.toUpperCase())) env[key] = process.env[key];
  }
  env.GIT_OPTIONAL_LOCKS = "0";
  env.GIT_TERMINAL_PROMPT = "0";
  return env;
}

function captureGit(args: string[], cwd: string): Promise<string> {
  return new Promise((resolve, reject) => {
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn("git", args, {
        cwd,
        env: gitEnvironment(),
        shell: false,
        windowsHide: true,
        stdio: ["ignore", "pipe", "ignore"]
      });
    } catch {
      reject(new Error("git is unavailable"));
      return;
    }
    let output = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error("git repository discovery timed out"));
    }, 10000);
    child.stdout?.on("data", (chunk: Buffer) => {
      output += chunk.toString("utf8");
      if (output.length > 16384) child.kill("SIGKILL");
    });
    child.once("error", () => {
      clearTimeout(timer);
      reject(new Error("git is unavailable"));
    });
    child.once("close", (code) => {
      clearTimeout(timer);
      if (code !== 0) {
        reject(new Error("workspace is not a Git repository"));
      } else {
        resolve(output);
      }
    });
  });
}

export async function discoverRepository(cwd: string): Promise<RepositoryInfo | undefined> {
  try {
    const output = await captureGit([
      "rev-parse",
      "--path-format=absolute",
      "--show-toplevel",
      "--absolute-git-dir",
      "--git-path",
      "hooks"
    ], cwd);
    const lines = output.trim().split(/\r?\n/);
    if (lines.length !== 3 || lines.some((line) => line.length === 0)) return undefined;
    return { root: path.resolve(lines[0]), gitDir: path.resolve(lines[1]), hooksDir: path.resolve(lines[2]) };
  } catch {
    return undefined;
  }
}

export async function safeFindingUri(repositoryRoot: string, finding: Finding): Promise<vscode.Uri | undefined> {
  const normalized = finding.file.replace(/\\/g, "/");
  if (!normalized || normalized.includes("\0") || path.isAbsolute(finding.file) || normalized.startsWith("/") ||
      normalized.split("/").some((part) => part === ".." || part === "")) {
    return undefined;
  }
  const candidate = path.resolve(repositoryRoot, ...normalized.split("/"));
  const relative = path.relative(repositoryRoot, candidate);
  if (relative === ".." || relative.startsWith(".." + path.sep) || path.isAbsolute(relative)) return undefined;
  try {
    const actual = await realpath(candidate);
    const actualRelative = path.relative(repositoryRoot, actual);
    if (actualRelative === ".." || actualRelative.startsWith(".." + path.sep) || path.isAbsolute(actualRelative)) {
      return undefined;
    }
    return vscode.Uri.file(actual);
  } catch {
    return undefined;
  }
}
