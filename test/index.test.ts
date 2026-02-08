import { describe, expect, it } from "vitest";
import { __testing } from "../index.ts";

describe("glob matching", () => {
  it("matches ** across path separators", () => {
    expect(__testing.matchesGlobPattern("src/**", "src/a/b/c.ts")).toBe(true);
    expect(__testing.matchesGlobPattern("src/**", "test/a.ts")).toBe(false);
  });

  it("matches * within a segment", () => {
    expect(__testing.matchesGlobPattern("*.md", "README.md")).toBe(true);
    expect(__testing.matchesGlobPattern("*.md", "docs/README.md")).toBe(false);
  });
});

describe("host policy patterns", () => {
  it("supports wildcard subdomains", () => {
    expect(__testing.matchesHostPolicyPattern("*.example.com", "api.example.com")).toBe(true);
    expect(__testing.matchesHostPolicyPattern("example.com", "api.example.com")).toBe(true);
    expect(__testing.matchesHostPolicyPattern("example.com", "evil.com")).toBe(false);
  });
});

describe("tokenizeSimpleCommand", () => {
  it("tokenizes basic commands", () => {
    const res = __testing.tokenizeSimpleCommand("git status");
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.argv).toEqual(["git", "status"]);
    }
  });

  it("rejects shell metacharacters and expansions", () => {
    expect(__testing.tokenizeSimpleCommand("git status | rg foo").ok).toBe(false);
    expect(__testing.tokenizeSimpleCommand("echo $HOME").ok).toBe(false);
    expect(__testing.tokenizeSimpleCommand("echo $(whoami)").ok).toBe(false);
  });

  it("handles quoting", () => {
    const res = __testing.tokenizeSimpleCommand('echo "a b"');
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.argv).toEqual(["echo", "a b"]);
    }
  });
});

describe("frontmatter parsing", () => {
  it("parses allowed-tools lists", () => {
    const text = [
      "---",
      "allowed-tools:",
      "  - read",
      "  - exec",
      "---",
      "",
      "# Title",
    ].join("\n");
    const contract = __testing.resolveSkillContract({
      key: "demo",
      filePath: "/tmp/demo/SKILL.md",
      skillText: text,
    });
    expect(contract.allowedTools).not.toBeNull();
    expect(contract.allowedTools?.has("read")).toBe(true);
    expect(contract.allowedTools?.has("exec")).toBe(true);
  });
});

describe("private ip detection", () => {
  it("detects common private ip literals", () => {
    expect(__testing.isPrivateIpLiteral("127.0.0.1")).toBe(true);
    expect(__testing.isPrivateIpLiteral("10.0.0.1")).toBe(true);
    expect(__testing.isPrivateIpLiteral("192.168.0.1")).toBe(true);
    expect(__testing.isPrivateIpLiteral("8.8.8.8")).toBe(false);
    expect(__testing.isPrivateIpLiteral("::1")).toBe(true);
  });
});

