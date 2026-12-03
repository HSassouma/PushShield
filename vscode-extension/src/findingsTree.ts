import * as vscode from "vscode";
import { Finding, Severity } from "./model/report";

type SeverityNode = { kind: "severity"; severity: Severity; findings: Finding[] };
type FileNode = { kind: "file"; file: string; severity: Severity; findings: Finding[] };
type FindingNode = { kind: "finding"; finding: Finding };
export type FindingTreeNode = SeverityNode | FileNode | FindingNode;

const severityOrder: Severity[] = ["critical", "high", "medium", "low"];

export class FindingsTreeProvider implements vscode.TreeDataProvider<FindingTreeNode> {
  private readonly changed = new vscode.EventEmitter<FindingTreeNode | undefined | void>();
  readonly onDidChangeTreeData = this.changed.event;
  private findings: Finding[] = [];
  private visibleSeverities = new Set<string>(["critical", "high", "medium", "low"]);

  setFindings(findings: Finding[], visibleSeverities: string[]): void {
    this.findings = findings.slice();
    this.visibleSeverities = new Set(visibleSeverities.map((item) => item.toLowerCase()));
    this.changed.fire();
  }

  getTreeItem(node: FindingTreeNode): vscode.TreeItem {
    if (node.kind === "severity") {
      const item = new vscode.TreeItem(node.severity.toUpperCase(), vscode.TreeItemCollapsibleState.Expanded);
      item.description = String(node.findings.length);
      item.iconPath = new vscode.ThemeIcon(node.severity === "critical" || node.severity === "high" ? "error" : "warning");
      return item;
    }
    if (node.kind === "file") {
      const item = new vscode.TreeItem(node.file, vscode.TreeItemCollapsibleState.Expanded);
      item.description = String(node.findings.length);
      item.iconPath = new vscode.ThemeIcon("file");
      return item;
    }
    const finding = node.finding;
    const item = new vscode.TreeItem(finding.description, vscode.TreeItemCollapsibleState.None);
    item.contextValue = "finding";
    item.description = finding.file + ":" + finding.line + " · " + finding.ruleId;
    item.tooltip = finding.severity.toUpperCase() + " · " + finding.confidence + (finding.maskedPreview ? " · " + finding.maskedPreview : "");
    item.iconPath = new vscode.ThemeIcon(finding.suppressed ? "info" : finding.severity === "critical" || finding.severity === "high" ? "error" : "warning");
    item.command = { command: "pushshield.openFinding", title: "Open Finding", arguments: [finding] };
    return item;
  }

  getChildren(node?: FindingTreeNode): FindingTreeNode[] {
    if (node?.kind === "finding") return [];
    if (node?.kind === "file") return node.findings.map((finding) => ({ kind: "finding", finding }));
    if (node?.kind === "severity") {
      const grouped = new Map<string, Finding[]>();
      for (const finding of node.findings) {
        const entries = grouped.get(finding.file) || [];
        entries.push(finding);
        grouped.set(finding.file, entries);
      }
      return Array.from(grouped.entries()).sort((a, b) => a[0].localeCompare(b[0])).map(([file, findings]) => ({
        kind: "file",
        file,
        severity: node.severity,
        findings
      }));
    }

    const grouped = new Map<Severity, Finding[]>();
    for (const finding of this.findings) {
      if (!this.visibleSeverities.has(finding.severity)) continue;
      const entries = grouped.get(finding.severity) || [];
      entries.push(finding);
      grouped.set(finding.severity, entries);
    }
    return severityOrder.filter((severity) => (grouped.get(severity)?.length || 0) > 0).map((severity) => ({
      kind: "severity",
      severity,
      findings: grouped.get(severity) || []
    }));
  }

  dispose(): void {
    this.changed.dispose();
  }
}
