import * as vscode from "vscode";

export class PushShieldLog {
  private readonly channel = vscode.window.createOutputChannel("PushShield");

  show(): void {
    this.channel.show(true);
  }

  info(message: string): void {
    this.channel.appendLine("[info] " + message);
  }

  warning(message: string): void {
    this.channel.appendLine("[warning] " + message);
  }

  failure(operation: string, code: string): void {
    this.channel.appendLine("[error] " + operation + " failed (" + code + ").");
  }

  dispose(): void {
    this.channel.dispose();
  }
}
