import { strict as assert } from "node:assert";
import { EventEmitter } from "node:events";
import { test } from "node:test";
import { EngineClient } from "./client";

function envelope(command: "version" | "scan", result: "allowed" | "blocked" = "allowed"): Record<string, unknown> {
  return {
    schemaVersion: "1.0",
    tool: "pushshield",
    engineVersion: "0.1.0",
    command,
    result,
    generatedAt: "2026-01-01T00:00:00Z",
    durationMs: 1,
    error: null,
    findings: [],
    warnings: [],
    build: { commit: "abc", date: "", goVersion: "go1.25", platform: "windows/amd64" }
  };
}

class FakeChild extends EventEmitter {
  pid: number | undefined = 4242;
  stdout = new EventEmitter();
  stderr = new EventEmitter();
  killed = false;
  kill(): boolean {
    this.killed = true;
    return true;
  }
}

function fakeClient(child: FakeChild, timeoutMs = 5000): EngineClient {
  const spawnImpl = (() => child) as unknown as typeof import("child_process").spawn;
  return new EngineClient("fake-engine", timeoutMs, spawnImpl);
}

function stdout(child: FakeChild, text: string): void {
  child.stdout.emit("data", Buffer.from(text, "utf8"));
}

test("resolves a valid version envelope", async () => {
  const child = new FakeChild();
  const pending = fakeClient(child).invoke(["version"], ".", "version");
  stdout(child, JSON.stringify(envelope("version")));
  child.emit("close", 0);
  const result = await pending;
  assert.equal(result.exitCode, 0);
  assert.equal(result.envelope.command, "version");
});

test("passes --json before the requested arguments", async () => {
  const child = new FakeChild();
  let seen: readonly unknown[] = [];
  const spawnImpl = ((_command: string, args: readonly unknown[]) => {
    seen = args;
    return child;
  }) as unknown as typeof import("child_process").spawn;
  const pending = new EngineClient("fake-engine", 5000, spawnImpl).invoke(["version"], ".", "version");
  stdout(child, JSON.stringify(envelope("version")));
  child.emit("close", 0);
  await pending;
  assert.deepEqual(seen, ["--json", "version"]);
});

test("includes sanitized stderr when the scanner emits invalid JSON", async () => {
  const child = new FakeChild();
  const pending = fakeClient(child).invoke(["version"], ".", "version");
  stdout(child, "not json");
  child.stderr.emit("data", Buffer.from("fatal: \u001b[31mboom\u001b[0m\nnext line", "utf8"));
  child.emit("close", 3);
  await assert.rejects(pending, (err: unknown) => {
    const e = err as { code?: string; message?: string };
    assert.equal(e.code, "invalid-json");
    assert.match(e.message || "", /boom/);
    assert.match(e.message || "", /next line/);
    assert.doesNotMatch(e.message || "", /\u001b/);
    return true;
  });
});

test("rejects a report for the wrong command", async () => {
  const child = new FakeChild();
  const pending = fakeClient(child).invoke(["scan"], ".", "scan");
  stdout(child, JSON.stringify(envelope("version")));
  child.emit("close", 0);
  await assert.rejects(pending, (err: unknown) => (err as { code?: string }).code === "invalid-report");
});

test("rejects invalid JSON without stderr noise", async () => {
  const child = new FakeChild();
  const pending = fakeClient(child).invoke(["version"], ".", "version");
  stdout(child, "");
  child.emit("close", 10);
  await assert.rejects(pending, (err: unknown) => (err as { code?: string }).code === "invalid-json");
});

test("times out and kills the child", async () => {
  const child = new FakeChild();
  child.pid = undefined; // avoid taskkill against a real PID on Windows
  const pending = fakeClient(child, 10).invoke(["scan"], ".", "scan");
  await assert.rejects(pending, (err: unknown) => (err as { code?: string }).code === "timeout");
  assert.equal(child.killed, true);
});

test("reports spawn failures", async () => {
  const spawnImpl = (() => {
    throw new Error("EACCES");
  }) as unknown as typeof import("child_process").spawn;
  const client = new EngineClient("missing", 1000, spawnImpl);
  await assert.rejects(client.invoke(["version"], ".", "version"), (err: unknown) => {
    const e = err as { code?: string; message?: string };
    assert.equal(e.code, "spawn");
    assert.match(e.message || "", /Could not start/);
    return true;
  });
});

test("bounds stderr excerpts", async () => {
  const child = new FakeChild();
  const pending = fakeClient(child).invoke(["version"], ".", "version");
  stdout(child, "not json");
  for (let i = 0; i < 200; i++) child.stderr.emit("data", Buffer.from("x".repeat(100), "utf8"));
  child.emit("close", 1);
  await assert.rejects(pending, (err: unknown) => {
    const message = (err as { message?: string }).message || "";
    assert.ok(message.length < 800, "stderr excerpt was not bounded: " + message.length);
    return true;
  });
});
