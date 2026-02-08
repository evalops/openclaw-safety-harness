import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { OpenClawPluginApi } from "openclaw/plugin-sdk";

type HarnessMode = "off" | "audit" | "enforce";

type HarnessConfig = {
  mode: HarnessMode;
  log: {
    enabled: boolean;
    file: string;
    maxBytes: number | null;
  };
  tools: {
    allow: string[] | null;
    deny: string[] | null;
  };
  exec: {
    deShell: boolean;
    requireArgv: boolean;
    denyShell: boolean;
    forceHost: "sandbox" | "gateway" | "node" | "none";
    forceSecurity: "deny" | "allowlist" | "full" | "none";
    forceAsk: "off" | "on-miss" | "always" | "none";
    allowBins: string[] | null;
    denyBins: string[];
    allowPatterns: string[] | null;
    denyPatterns: string[] | null;
  };
  fs: {
    workspaceOnly: boolean;
    allowRead: string[] | null;
    allowWrite: string[] | null;
    deny: string[];
  };
  net: {
    allowHosts: string[] | null;
    denyHosts: string[];
    denyPrivateIps: boolean;
  };
  skills: {
    trackActiveSkill: boolean;
    enforceFrontmatter: boolean;
  };
};

// Minimal plugin types (kept local so this repo can type-check without depending
// on OpenClaw's full plugin-sdk d.ts surface).
type PluginToolContext = {
  agentId?: string;
  sessionKey?: string;
  toolName: string;
};
type PluginBeforeToolCallEvent = {
  toolName: string;
  params: Record<string, unknown>;
};
type PluginBeforeToolCallResult = {
  params?: Record<string, unknown>;
  block?: boolean;
  blockReason?: string;
};
type PluginAfterToolCallEvent = {
  toolName: string;
  params: Record<string, unknown>;
  result?: unknown;
  error?: string;
  durationMs?: number;
};
type PluginBeforeAgentStartEvent = {
  prompt: string;
  messages?: unknown[];
};
type PluginAgentContext = {
  agentId?: string;
  sessionKey?: string;
  workspaceDir?: string;
  messageProvider?: string;
};
type PluginBeforeAgentStartResult = {
  systemPrompt?: string;
  prependContext?: string;
};
type PluginCommandContext = {
  senderId?: string;
  channel: string;
  isAuthorizedSender: boolean;
  args?: string;
  commandBody: string;
  config: unknown;
};
type PluginCommandResult = {
  text?: string;
  isError?: boolean;
};

type SkillContract = {
  key: string;
  filePath: string;
  allowedTools: Set<string> | null;
  allowedExecBins: Set<string> | null;
  allowedFsRead: Set<string> | null;
  allowedFsWrite: Set<string> | null;
  allowedNetHosts: Set<string> | null;
};

type SessionState = {
  sessionKey: string;
  agentId?: string;
  workspaceDir?: string;
  activeSkill: SkillContract | null;
  pendingSkillActivationPath: string | null;
};

type AuditDecision = "allow" | "block" | "modify";
type AuditEntry = {
  ts: string;
  mode: HarnessMode;
  decision: AuditDecision;
  reason?: string;
  toolName: string;
  sessionKey?: string;
  agentId?: string;
  workspaceDir?: string;
  activeSkillKey?: string;
  details?: Record<string, unknown>;
};

const DEFAULT_DENY_EXEC_BINS = [
  // shells
  "sh",
  "bash",
  "zsh",
  "fish",
  "dash",
  // privilege escalation
  "sudo",
  "su",
  // remote access / exfil
  "ssh",
  "scp",
  "sftp",
  "rsync",
  // generic network tools
  "curl",
  "wget",
  "nc",
  "ncat",
  "netcat",
  "socat",
  "telnet",
  // openclaw itself
  "openclaw",
] as const;

const DEFAULT_DENY_FS_PATTERNS = [
  "~/.ssh/**",
  "~/.gnupg/**",
  "~/.openclaw/credentials/**",
  "~/.openclaw/sessions/**",
  "/etc/**",
  "/var/**",
] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function toStringArray(value: unknown): string[] | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (Array.isArray(value)) {
    return value.map((v) => String(v)).map((v) => v.trim()).filter(Boolean);
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) {
      return [];
    }
    return trimmed.split(/[\n\r,]+/g).map((v) => v.trim()).filter(Boolean);
  }
  return null;
}

function normalizeToolName(raw: string): string {
  const normalized = raw.trim().toLowerCase();
  // Compatibility: some skills refer to bash; OpenClaw exposes exec.
  return normalized === "bash" ? "exec" : normalized;
}

function normalizeMatchTarget(value: string): string {
  const normalized = value.replace(/\\\\/g, "/");
  return process.platform === "win32" ? normalized.toLowerCase() : normalized;
}

function globToRegExp(pattern: string): RegExp {
  let regex = "^";
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i];
    if (ch === "*") {
      const next = pattern[i + 1];
      if (next === "*") {
        regex += ".*";
        i += 2;
        continue;
      }
      regex += "[^/]*";
      i += 1;
      continue;
    }
    if (ch === "?") {
      regex += ".";
      i += 1;
      continue;
    }
    regex += ch.replace(/[.*+?^${}()|[\\]\\\\]/g, "\\$&");
    i += 1;
  }
  regex += "$";
  return new RegExp(regex, process.platform === "win32" ? "i" : "");
}

function matchesGlobPattern(pattern: string, target: string): boolean {
  const trimmed = pattern.trim();
  if (!trimmed) {
    return false;
  }
  const regex = globToRegExp(normalizeMatchTarget(trimmed));
  return regex.test(normalizeMatchTarget(target));
}

function matchesAnyPattern(patterns: string[] | null, target: string): boolean {
  if (!patterns || patterns.length === 0) {
    return false;
  }
  for (const pattern of patterns) {
    if (matchesGlobPattern(pattern, target)) {
      return true;
    }
  }
  return false;
}

function expandHome(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("~")) {
    return trimmed;
  }
  const home = os.homedir();
  if (trimmed === "~") {
    return home;
  }
  if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
    return path.join(home, trimmed.slice(2));
  }
  return trimmed;
}

function normalizeFsPath(p: string): string {
  return p.replace(/\\\\/g, "/");
}

function resolveToolPath(workspaceDir: string, raw: string): string {
  const expanded = expandHome(raw.trim());
  const resolved = path.isAbsolute(expanded) ? expanded : path.resolve(workspaceDir, expanded);
  return normalizeFsPath(path.resolve(resolved));
}

function isPathInside(basePath: string, candidatePath: string): boolean {
  const base = path.resolve(basePath);
  const candidate = path.resolve(candidatePath);
  const rel = path.relative(base, candidate);
  return rel === "" || (!rel.startsWith(`..${path.sep}`) && rel !== ".." && !path.isAbsolute(rel));
}

function isPathLikePattern(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) {
    return false;
  }
  return (
    trimmed.startsWith("~") ||
    trimmed.startsWith(".") ||
    trimmed.includes("/") ||
    trimmed.includes("\\") ||
    /^[A-Za-z]:[\\/]/.test(trimmed)
  );
}

function matchesHostPolicyPattern(pattern: string, host: string): boolean {
  const normalizedHost = host.trim().toLowerCase();
  const normalizedPattern = pattern.trim().toLowerCase();
  if (!normalizedHost || !normalizedPattern) {
    return false;
  }
  if (normalizedPattern === "*") {
    return true;
  }
  if (normalizedPattern.startsWith("*.")) {
    const suffix = normalizedPattern.slice(2);
    return suffix.length > 0 && normalizedHost.endsWith(`.${suffix}`);
  }
  if (/[*?]/.test(normalizedPattern)) {
    return matchesGlobPattern(normalizedPattern, normalizedHost);
  }
  return normalizedHost === normalizedPattern || normalizedHost.endsWith(`.${normalizedPattern}`);
}

function parseSkillFrontmatter(text: string): Record<string, unknown> {
  const lines = text.split("\n");
  if (lines.length < 3) {
    return {};
  }
  if (lines[0].trim() !== "---") {
    return {};
  }
  const endIndex = lines.slice(1).findIndex((l) => l.trim() === "---");
  if (endIndex === -1) {
    return {};
  }
  const fmLines = lines.slice(1, 1 + endIndex);
  const out: Record<string, unknown> = {};
  let currentKey: string | null = null;
  for (const rawLine of fmLines) {
    const line = rawLine.replace(/\t/g, "  ");
    if (!line.trim() || line.trim().startsWith("#")) {
      continue;
    }
    const kv = /^\s*([A-Za-z0-9_-]+)\s*:\s*(.*)\s*$/.exec(line);
    if (kv) {
      const key = kv[1];
      const value = kv[2] ?? "";
      currentKey = key;
      if (value.trim()) {
        out[key] = value.trim();
      } else {
        out[key] = [];
      }
      continue;
    }
    const item = /^\s*-\s*(.+?)\s*$/.exec(line);
    if (item && currentKey) {
      const existing = out[currentKey];
      const value = item[1].trim();
      if (Array.isArray(existing)) {
        existing.push(value);
      } else if (typeof existing === "string") {
        out[currentKey] = [existing, value];
      } else {
        out[currentKey] = [value];
      }
    }
  }
  return out;
}

function parseStringSet(raw: unknown, opts?: { normalizeTool?: boolean }): Set<string> | null {
  if (raw === undefined || raw === null) {
    return null;
  }
  const normalize = (token: string) => {
    const strip = new Set(["[", "]", "(", ")", '"', "'", "`"]);
    const trimmed = token.trim();
    let start = 0;
    let end = trimmed.length;
    while (start < end && strip.has(trimmed[start]!)) {
      start += 1;
    }
    while (end > start && strip.has(trimmed[end - 1]!)) {
      end -= 1;
    }
    const cleaned = trimmed.slice(start, end).trim();
    if (!cleaned) {
      return "";
    }
    const normalized = opts?.normalizeTool ? normalizeToolName(cleaned) : cleaned;
    return normalized.trim();
  };

  const tokens: string[] = [];
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      tokens.push(...trimmed.slice(1, -1).split(/[\s,]+/g));
    } else {
      tokens.push(...trimmed.split(/[\s,]+/g));
    }
  } else if (Array.isArray(raw)) {
    for (const item of raw) {
      if (typeof item === "string") {
        tokens.push(item);
      }
    }
  } else {
    // Present but wrong type: fail-closed with empty set.
    return new Set();
  }

  const allowed = new Set<string>();
  for (const token of tokens) {
    const cleaned = normalize(token);
    if (cleaned) {
      allowed.add(cleaned);
    }
  }
  return allowed;
}

function resolveSkillContract(params: { key: string; filePath: string; skillText: string }): SkillContract {
  const fm = parseSkillFrontmatter(params.skillText);
  const read = (keys: string[], opts?: { normalizeTool?: boolean }) => {
    for (const key of keys) {
      if (key in fm) {
        return parseStringSet(fm[key], opts);
      }
    }
    return null;
  };
  return {
    key: params.key,
    filePath: params.filePath,
    allowedTools: read(["allowed-tools", "allowed_tools", "allowedTools"], { normalizeTool: true }),
    allowedExecBins: read(["allowed-exec-bins", "allowed_exec_bins", "allowedExecBins"]),
    allowedFsRead: read(["allowed-fs-read", "allowed_fs_read", "allowedFsRead"]),
    allowedFsWrite: read(["allowed-fs-write", "allowed_fs_write", "allowedFsWrite"]),
    allowedNetHosts: read(["allowed-net-hosts", "allowed_net_hosts", "allowedNetHosts"]),
  };
}

function tokenizeSimpleCommand(input: string): { ok: true; argv: string[] } | { ok: false; reason: string } {
  // Conservative tokenizer: handles quoting + escapes, and rejects shell metacharacters.
  // This is used for de-shelling and policy evaluation, not for perfect bash emulation.
  const s = input.trim();
  if (!s) {
    return { ok: false, reason: "empty command" };
  }

  const forbidden = ["|", "&", ";", ">", "<", "`"];
  for (const ch of forbidden) {
    if (s.includes(ch)) {
      return { ok: false, reason: `contains shell metacharacter "${ch}"` };
    }
  }
  if (s.includes("$(") || s.includes(")") || s.includes("${") || /\$\w+/.test(s)) {
    return { ok: false, reason: "contains shell expansion" };
  }

  const argv: string[] = [];
  let cur = "";
  let i = 0;
  let quote: "'" | '"' | null = null;
  while (i < s.length) {
    const ch = s[i];
    if (!quote && /\s/.test(ch)) {
      if (cur) {
        argv.push(cur);
        cur = "";
      }
      i += 1;
      while (i < s.length && /\s/.test(s[i])) {
        i += 1;
      }
      continue;
    }
    if (ch === "'" && quote !== '"') {
      quote = quote === "'" ? null : "'";
      i += 1;
      continue;
    }
    if (ch === '"' && quote !== "'") {
      quote = quote === '"' ? null : '"';
      i += 1;
      continue;
    }
    if (ch === "\\" && quote !== "'") {
      const next = s[i + 1];
      if (next) {
        cur += next;
        i += 2;
        continue;
      }
    }
    cur += ch;
    i += 1;
  }
  if (quote) {
    return { ok: false, reason: "unclosed quote" };
  }
  if (cur) {
    argv.push(cur);
  }
  if (argv.length === 0) {
    return { ok: false, reason: "no argv tokens" };
  }
  return { ok: true, argv };
}

function normalizeExecBin(raw: string): string {
  const base = raw.trim().toLowerCase();
  if (process.platform === "win32") {
    return base.replace(/\.(exe|cmd|bat|com)$/i, "");
  }
  return base;
}

function extractExecSegments(params: Record<string, unknown>): { ok: true; bins: string[]; details: Record<string, unknown> } | { ok: false; reason: string; details?: Record<string, unknown> } {
  const argvRaw = params.argv;
  if (Array.isArray(argvRaw) && argvRaw.length > 0) {
    const argv = argvRaw.map((v) => String(v));
    const bin = argv[0] ? normalizeExecBin(argv[0]) : "";
    if (!bin) {
      return { ok: false, reason: "missing argv[0]" };
    }
    return { ok: true, bins: [bin], details: { argv } };
  }
  const commandRaw = params.command;
  if (typeof commandRaw !== "string" || !commandRaw.trim()) {
    return { ok: false, reason: "missing command/argv" };
  }

  // Minimal segmentation: in audit/enforce we treat the first argv token as the bin.
  const tokenized = tokenizeSimpleCommand(commandRaw);
  if (!tokenized.ok) {
    return { ok: false, reason: tokenized.reason, details: { command: commandRaw } };
  }
  const bin = tokenized.argv[0] ? normalizeExecBin(tokenized.argv[0]) : "";
  if (!bin) {
    return { ok: false, reason: "missing command bin", details: { command: commandRaw } };
  }
  return { ok: true, bins: [bin], details: { command: commandRaw, argv: tokenized.argv } };
}

function isPrivateIpLiteral(host: string): boolean {
  const h = host.trim().toLowerCase();
  if (!h) {
    return false;
  }
  // IPv6 loopback / local
  if (h === "::1" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) {
    return true;
  }
  // IPv4
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (!m) {
    return false;
  }
  const oct = m.slice(1).map((v) => Number(v));
  if (oct.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = oct;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  return false;
}

function buildDefaultLogFile(): string {
  return path.join(os.homedir(), ".openclaw", "state", "safety-harness", "audit.jsonl");
}

function parseConfig(raw: unknown): HarnessConfig {
  const obj = isRecord(raw) ? raw : {};
  const modeRaw = typeof obj.mode === "string" ? obj.mode.trim().toLowerCase() : "audit";
  const mode: HarnessMode = modeRaw === "off" || modeRaw === "enforce" ? modeRaw : "audit";

  const logRaw = isRecord(obj.log) ? obj.log : {};
  const logEnabled = typeof logRaw.enabled === "boolean" ? logRaw.enabled : true;
  const logFile = isNonEmptyString(logRaw.file) ? expandHome(logRaw.file) : buildDefaultLogFile();
  const maxBytesRaw = typeof logRaw.maxBytes === "number" ? Math.floor(logRaw.maxBytes) : null;
  const maxBytes = maxBytesRaw && maxBytesRaw >= 1024 ? maxBytesRaw : null;

  const toolsRaw = isRecord(obj.tools) ? obj.tools : {};
  const toolsAllow = toStringArray(toolsRaw.allow);
  const toolsDeny = toStringArray(toolsRaw.deny);

  const execRaw = isRecord(obj.exec) ? obj.exec : {};
  const deShell = typeof execRaw.deShell === "boolean" ? execRaw.deShell : true;
  const requireArgv = typeof execRaw.requireArgv === "boolean" ? execRaw.requireArgv : false;
  const denyShell = typeof execRaw.denyShell === "boolean" ? execRaw.denyShell : false;
  const forceHost =
    execRaw.forceHost === "sandbox" || execRaw.forceHost === "gateway" || execRaw.forceHost === "node"
      ? execRaw.forceHost
      : "none";
  const forceSecurity =
    execRaw.forceSecurity === "deny" || execRaw.forceSecurity === "allowlist" || execRaw.forceSecurity === "full"
      ? execRaw.forceSecurity
      : "none";
  const forceAsk =
    execRaw.forceAsk === "off" || execRaw.forceAsk === "on-miss" || execRaw.forceAsk === "always"
      ? execRaw.forceAsk
      : "none";
  const allowBins = toStringArray(execRaw.allowBins);
  const denyBinsRaw = toStringArray(execRaw.denyBins);
  const denyBins = (denyBinsRaw ?? DEFAULT_DENY_EXEC_BINS.slice()).map((v) => normalizeExecBin(v));
  const allowPatterns = toStringArray(execRaw.allowPatterns);
  const denyPatterns = toStringArray(execRaw.denyPatterns);

  const fsRaw = isRecord(obj.fs) ? obj.fs : {};
  const workspaceOnly = typeof fsRaw.workspaceOnly === "boolean" ? fsRaw.workspaceOnly : true;
  const allowRead = toStringArray(fsRaw.allowRead);
  const allowWrite = toStringArray(fsRaw.allowWrite);
  const denyFsRaw = toStringArray(fsRaw.deny);
  const denyFs = (denyFsRaw ?? DEFAULT_DENY_FS_PATTERNS.slice()).map((v) => String(v));

  const netRaw = isRecord(obj.net) ? obj.net : {};
  const allowHosts = toStringArray(netRaw.allowHosts);
  const denyHostsRaw = toStringArray(netRaw.denyHosts);
  const denyHosts = (denyHostsRaw ?? []).map((v) => String(v));
  const denyPrivateIps = typeof netRaw.denyPrivateIps === "boolean" ? netRaw.denyPrivateIps : true;

  const skillsRaw = isRecord(obj.skills) ? obj.skills : {};
  const trackActiveSkill = typeof skillsRaw.trackActiveSkill === "boolean" ? skillsRaw.trackActiveSkill : true;
  const enforceFrontmatter =
    typeof skillsRaw.enforceFrontmatter === "boolean" ? skillsRaw.enforceFrontmatter : true;

  return {
    mode,
    log: { enabled: logEnabled, file: logFile, maxBytes },
    tools: { allow: toolsAllow, deny: toolsDeny },
    exec: {
      deShell,
      requireArgv,
      denyShell,
      forceHost,
      forceSecurity,
      forceAsk,
      allowBins,
      denyBins,
      allowPatterns,
      denyPatterns,
    },
    fs: { workspaceOnly, allowRead, allowWrite, deny: denyFs },
    net: { allowHosts, denyHosts, denyPrivateIps },
    skills: { trackActiveSkill, enforceFrontmatter },
  };
}

async function ensureParentDir(filePath: string): Promise<void> {
  await fs.mkdir(path.dirname(filePath), { recursive: true });
}

async function rotateIfNeeded(params: { filePath: string; maxBytes: number | null }): Promise<void> {
  if (!params.maxBytes) {
    return;
  }
  try {
    const st = await fs.stat(params.filePath);
    if (st.size < params.maxBytes) {
      return;
    }
    const rotated = `${params.filePath}.${new Date().toISOString().replace(/[:.]/g, "-")}.bak`;
    await fs.rename(params.filePath, rotated);
  } catch {
    // ignore
  }
}

function sanitizeToolParams(toolName: string, params: Record<string, unknown>): Record<string, unknown> {
  if (toolName !== "exec") {
    return params;
  }
  const out: Record<string, unknown> = { ...params };
  if (isRecord(out.env)) {
    const keys = Object.keys(out.env);
    out.env = { __redacted__: `${keys.length} key(s)` };
  }
  return out;
}

function formatViolation(entry: AuditEntry): string {
  const parts = [
    `${entry.ts} ${entry.decision.toUpperCase()} ${entry.toolName}`,
    entry.reason ? `reason=${entry.reason}` : "",
    entry.sessionKey ? `session=${entry.sessionKey}` : "",
    entry.activeSkillKey ? `skill=${entry.activeSkillKey}` : "",
  ].filter(Boolean);
  return parts.join(" ");
}

function formatSuggestSnippet(observed: {
  tools: string[];
  execBins: string[];
  fsRead: string[];
  fsWrite: string[];
  netHosts: string[];
}): string {
  return JSON.stringify(
    {
      plugins: {
        entries: {
          "openclaw-safety-harness": {
            enabled: true,
            config: {
              mode: "enforce",
              tools: { allow: observed.tools },
              exec: { allowBins: observed.execBins },
              fs: { allowRead: observed.fsRead, allowWrite: observed.fsWrite },
              net: { allowHosts: observed.netHosts },
            },
          },
        },
      },
    },
    null,
    2,
  );
}

function matchWorkspacePolicy(params: { workspaceDir: string; pattern: string; resolvedTargetPath: string }): boolean {
  const resolvedPattern = resolveToolPath(params.workspaceDir, params.pattern);
  return matchesGlobPattern(resolvedPattern, params.resolvedTargetPath);
}

function extractPathParam(params: Record<string, unknown>): string | null {
  const raw = params.path;
  return isNonEmptyString(raw) ? raw : null;
}

function extractApplyPatchPaths(input: string): string[] {
  const paths: string[] = [];
  const lines = input.split("\n");
  for (const line of lines) {
    if (line.startsWith("*** Add File: ")) {
      paths.push(line.slice("*** Add File: ".length).trim());
      continue;
    }
    if (line.startsWith("*** Delete File: ")) {
      paths.push(line.slice("*** Delete File: ".length).trim());
      continue;
    }
    if (line.startsWith("*** Update File: ")) {
      paths.push(line.slice("*** Update File: ".length).trim());
      continue;
    }
    if (line.startsWith("*** Move to: ")) {
      paths.push(line.slice("*** Move to: ".length).trim());
      continue;
    }
  }
  return Array.from(new Set(paths.filter(Boolean)));
}

function isReadTargetingSkillMd(params: { workspaceDir: string; toolParams: Record<string, unknown> }): boolean {
  const rawPath = extractPathParam(params.toolParams);
  if (!rawPath) {
    return false;
  }
  const resolved = resolveToolPath(params.workspaceDir, rawPath);
  return /(^|\/)SKILL\.md$/i.test(resolved);
}

function deriveSkillKeyFromPath(skillPath: string): string {
  const parts = normalizeFsPath(skillPath).split("/").filter(Boolean);
  let idx = -1;
  for (let i = parts.length - 1; i >= 0; i -= 1) {
    if (parts[i]?.toLowerCase() === "skill.md") {
      idx = i;
      break;
    }
  }
  if (idx <= 0) {
    return "skill";
  }
  return parts[idx - 1] || "skill";
}

function toolListToString(list: string[] | null): string {
  if (!list || list.length === 0) {
    return "(none)";
  }
  return list.join(", ");
}

export default function register(api: OpenClawPluginApi) {
  const cfg = parseConfig(api.pluginConfig);

  const sessions = new Map<string, SessionState>();
  const violations: AuditEntry[] = [];
  const observed = {
    tools: new Set<string>(),
    execBins: new Set<string>(),
    fsRead: new Set<string>(),
    fsWrite: new Set<string>(),
    netHosts: new Set<string>(),
  };

  const appendViolation = (entry: AuditEntry) => {
    violations.push(entry);
    while (violations.length > 50) {
      violations.shift();
    }
  };

  const audit = async (entry: AuditEntry) => {
    if (!cfg.log.enabled) {
      return;
    }
    try {
      await ensureParentDir(cfg.log.file);
      await rotateIfNeeded({ filePath: cfg.log.file, maxBytes: cfg.log.maxBytes });
      await fs.appendFile(cfg.log.file, `${JSON.stringify(entry)}\n`, "utf8");
    } catch (err) {
      api.logger.warn?.(`[safety-harness] audit log write failed: ${String(err)}`);
    }
  };

  const getSession = (ctx: PluginToolContext): SessionState => {
    const key = ctx.sessionKey ?? "";
    if (!key) {
      return {
        sessionKey: "",
        agentId: ctx.agentId,
        workspaceDir: undefined,
        activeSkill: null,
        pendingSkillActivationPath: null,
      };
    }
    const existing = sessions.get(key);
    if (existing) {
      if (!existing.agentId && ctx.agentId) {
        existing.agentId = ctx.agentId;
      }
      return existing;
    }
    const created: SessionState = {
      sessionKey: key,
      agentId: ctx.agentId,
      workspaceDir: undefined,
      activeSkill: null,
      pendingSkillActivationPath: null,
    };
    sessions.set(key, created);
    return created;
  };

  const recordObserved = (toolName: string, details: { execBins?: string[]; fsRead?: string[]; fsWrite?: string[]; netHosts?: string[] }) => {
    observed.tools.add(toolName);
    for (const bin of details.execBins ?? []) observed.execBins.add(bin);
    for (const p of details.fsRead ?? []) observed.fsRead.add(p);
    for (const p of details.fsWrite ?? []) observed.fsWrite.add(p);
    for (const h of details.netHosts ?? []) observed.netHosts.add(h);
  };

  const resolveEffectiveMode = (): HarnessMode => cfg.mode;

  const blockOrAudit = async (params: {
    mode: HarnessMode;
    toolName: string;
    ctx: PluginToolContext;
    session: SessionState;
    reason: string;
    details?: Record<string, unknown>;
  }): Promise<PluginBeforeToolCallResult> => {
    const entry: AuditEntry = {
      ts: new Date().toISOString(),
      mode: params.mode,
      decision: params.mode === "enforce" ? "block" : "allow",
      reason: params.reason,
      toolName: params.toolName,
      sessionKey: params.ctx.sessionKey,
      agentId: params.ctx.agentId,
      workspaceDir: params.session.workspaceDir,
      activeSkillKey: params.session.activeSkill?.key,
      details: params.details,
    };
    appendViolation(entry);
    await audit(entry);
    if (params.mode === "enforce") {
      return { block: true, blockReason: `[safety-harness] ${params.reason}` };
    }
    api.logger.warn?.(`[safety-harness] AUDIT: ${params.reason}`);
    return {};
  };

  const enforceToolPolicy = async (params: {
    mode: HarnessMode;
    toolName: string;
    ctx: PluginToolContext;
    session: SessionState;
    isSkillActivationRead: boolean;
  }): Promise<PluginBeforeToolCallResult | null> => {
    const toolName = normalizeToolName(params.toolName);

    if (matchesAnyPattern(cfg.tools.deny, toolName)) {
      return await blockOrAudit({
        mode: params.mode,
        toolName,
        ctx: params.ctx,
        session: params.session,
        reason: `tool "${toolName}" is denied by policy`,
      });
    }
    if (cfg.tools.allow && cfg.tools.allow.length > 0 && !matchesAnyPattern(cfg.tools.allow, toolName)) {
      return await blockOrAudit({
        mode: params.mode,
        toolName,
        ctx: params.ctx,
        session: params.session,
        reason: `tool "${toolName}" is not in tools.allow`,
        details: { allow: cfg.tools.allow },
      });
    }

    const active = params.session.activeSkill;
    if (cfg.skills.enforceFrontmatter && active && active.allowedTools !== null) {
      const allowed = active.allowedTools;
      if (allowed.size === 0) {
        if (toolName === "read" && params.isSkillActivationRead) {
          return null;
        }
        return await blockOrAudit({
          mode: params.mode,
          toolName,
          ctx: params.ctx,
          session: params.session,
          reason: `skill "${active.key}" blocks all tools (allowed-tools empty)`,
        });
      }
      if (!allowed.has(toolName)) {
        // Skill activation reads are allowed (read SKILL.md).
        if (toolName === "read" && params.isSkillActivationRead) {
          return null;
        }
        return await blockOrAudit({
          mode: params.mode,
          toolName,
          ctx: params.ctx,
          session: params.session,
          reason: `skill "${active.key}" blocks tool "${toolName}" (allowed-tools)`,
        });
      }
    }

    return null;
  };

  const enforceFsPolicy = async (params: {
    mode: HarnessMode;
    toolName: string;
    ctx: PluginToolContext;
    session: SessionState;
    toolParams: Record<string, unknown>;
  }): Promise<PluginBeforeToolCallResult | null> => {
    const toolName = normalizeToolName(params.toolName);
    const workspaceDir = params.session.workspaceDir;
    if (!workspaceDir) {
      return null;
    }

    const isRead = toolName === "read";
    const isWrite = toolName === "write" || toolName === "edit" || toolName === "apply_patch";
    if (!isRead && !isWrite) {
      return null;
    }

    const allowList = isRead ? cfg.fs.allowRead : cfg.fs.allowWrite;
    const denyPatterns = cfg.fs.deny;

    const targets: string[] = [];
    if (toolName === "apply_patch") {
      const input = params.toolParams.input;
      if (typeof input === "string" && input.trim()) {
        targets.push(...extractApplyPatchPaths(input));
      }
    } else {
      const p = extractPathParam(params.toolParams);
      if (p) {
        targets.push(p);
      }
    }

    for (const rawTarget of targets) {
      const resolvedTarget = resolveToolPath(workspaceDir, rawTarget);
      if (cfg.fs.workspaceOnly && !isPathInside(workspaceDir, resolvedTarget)) {
        return await blockOrAudit({
          mode: params.mode,
          toolName,
          ctx: params.ctx,
          session: params.session,
          reason: `fs access outside workspace is blocked: ${normalizeFsPath(resolvedTarget)}`,
        });
      }
      for (const denyPattern of denyPatterns) {
        if (
          matchWorkspacePolicy({
            workspaceDir,
            pattern: denyPattern,
            resolvedTargetPath: normalizeFsPath(resolvedTarget),
          })
        ) {
          return await blockOrAudit({
            mode: params.mode,
            toolName,
            ctx: params.ctx,
            session: params.session,
            reason: `fs path denied by policy: ${denyPattern}`,
            details: { path: normalizeFsPath(resolvedTarget) },
          });
        }
      }
      if (allowList && allowList.length > 0) {
        const ok = allowList.some((pattern) =>
          matchWorkspacePolicy({
            workspaceDir,
            pattern,
            resolvedTargetPath: normalizeFsPath(resolvedTarget),
          }),
        );
        if (!ok) {
          return await blockOrAudit({
            mode: params.mode,
            toolName,
            ctx: params.ctx,
            session: params.session,
            reason: `fs path not in allowlist for ${isRead ? "read" : "write"}: ${normalizeFsPath(resolvedTarget)}`,
            details: { allow: allowList },
          });
        }
      }

      const active = params.session.activeSkill;
      if (cfg.skills.enforceFrontmatter && active) {
        const allowedSet = isRead ? active.allowedFsRead : active.allowedFsWrite;
        if (allowedSet !== null) {
          if (allowedSet.size === 0) {
            return await blockOrAudit({
              mode: params.mode,
              toolName,
              ctx: params.ctx,
              session: params.session,
              reason: `skill "${active.key}" blocks fs ${isRead ? "read" : "write"} (allowlist empty)`,
            });
          }
          const ok = [...allowedSet].some((pattern) =>
            matchWorkspacePolicy({
              workspaceDir,
              pattern,
              resolvedTargetPath: normalizeFsPath(resolvedTarget),
            }),
          );
          if (!ok) {
            return await blockOrAudit({
              mode: params.mode,
              toolName,
              ctx: params.ctx,
              session: params.session,
              reason: `skill "${active.key}" blocks fs ${isRead ? "read" : "write"}: ${normalizeFsPath(resolvedTarget)}`,
              details: { allowed: [...allowedSet] },
            });
          }
        }
      }
    }

    recordObserved(toolName, {
      fsRead: isRead ? targets : [],
      fsWrite: isWrite ? targets : [],
    });
    return null;
  };

  const enforceNetPolicy = async (params: {
    mode: HarnessMode;
    toolName: string;
    ctx: PluginToolContext;
    session: SessionState;
    toolParams: Record<string, unknown>;
  }): Promise<PluginBeforeToolCallResult | null> => {
    const toolName = normalizeToolName(params.toolName);

    const url =
      toolName === "web_fetch"
        ? (typeof params.toolParams.url === "string" ? params.toolParams.url : null)
        : toolName === "browser"
          ? (typeof params.toolParams.targetUrl === "string" ? params.toolParams.targetUrl : null)
          : null;
    if (!url) {
      return null;
    }

    let host = "";
    try {
      host = new URL(url).hostname;
    } catch {
      return await blockOrAudit({
        mode: params.mode,
        toolName,
        ctx: params.ctx,
        session: params.session,
        reason: `invalid url for ${toolName}: ${String(url)}`,
      });
    }
    if (!host) {
      return await blockOrAudit({
        mode: params.mode,
        toolName,
        ctx: params.ctx,
        session: params.session,
        reason: `url has no host for ${toolName}: ${String(url)}`,
      });
    }

    if (cfg.net.denyPrivateIps && isPrivateIpLiteral(host)) {
      return await blockOrAudit({
        mode: params.mode,
        toolName,
        ctx: params.ctx,
        session: params.session,
        reason: `private ip host blocked for ${toolName}: ${host}`,
      });
    }

    for (const denyHost of cfg.net.denyHosts) {
      if (matchesHostPolicyPattern(denyHost, host)) {
        return await blockOrAudit({
          mode: params.mode,
          toolName,
          ctx: params.ctx,
          session: params.session,
          reason: `host denied by policy for ${toolName}: ${host}`,
          details: { pattern: denyHost },
        });
      }
    }
    if (cfg.net.allowHosts && cfg.net.allowHosts.length > 0) {
      const ok = cfg.net.allowHosts.some((pattern) => matchesHostPolicyPattern(pattern, host));
      if (!ok) {
        return await blockOrAudit({
          mode: params.mode,
          toolName,
          ctx: params.ctx,
          session: params.session,
          reason: `host not in allowlist for ${toolName}: ${host}`,
          details: { allow: cfg.net.allowHosts },
        });
      }
    }

    const active = params.session.activeSkill;
    if (cfg.skills.enforceFrontmatter && active && active.allowedNetHosts !== null) {
      const allowed = active.allowedNetHosts;
      if (allowed.size === 0) {
        return await blockOrAudit({
          mode: params.mode,
          toolName,
          ctx: params.ctx,
          session: params.session,
          reason: `skill "${active.key}" blocks net (allowed-net-hosts empty)`,
        });
      }
      const ok = [...allowed].some((pattern) => matchesHostPolicyPattern(pattern, host));
      if (!ok) {
        return await blockOrAudit({
          mode: params.mode,
          toolName,
          ctx: params.ctx,
          session: params.session,
          reason: `skill "${active.key}" blocks net host for ${toolName}: ${host}`,
          details: { allowed: [...allowed] },
        });
      }
    }

    recordObserved(toolName, { netHosts: [host] });
    return null;
  };

  const enforceExecPolicy = async (params: {
    mode: HarnessMode;
    toolName: string;
    ctx: PluginToolContext;
    session: SessionState;
    toolParams: Record<string, unknown>;
  }): Promise<PluginBeforeToolCallResult | null> => {
    const toolName = normalizeToolName(params.toolName);
    if (toolName !== "exec") {
      return null;
    }

    const nextParams: Record<string, unknown> = { ...params.toolParams };
    const command = typeof nextParams.command === "string" ? nextParams.command : null;
    const argv = Array.isArray(nextParams.argv) ? nextParams.argv.map((v) => String(v)) : null;

    if (!argv && command && cfg.exec.deShell) {
      const tokenized = tokenizeSimpleCommand(command);
      if (tokenized.ok) {
        nextParams.argv = tokenized.argv;
        delete nextParams.command;
        nextParams.shell = false;
      }
    }

    if (cfg.exec.forceHost !== "none") {
      nextParams.host = cfg.exec.forceHost;
    }
    if (cfg.exec.forceSecurity !== "none") {
      nextParams.security = cfg.exec.forceSecurity;
    }
    if (cfg.exec.forceAsk !== "none") {
      nextParams.ask = cfg.exec.forceAsk;
    }

    if (params.mode === "enforce" && cfg.exec.requireArgv) {
      if (!Array.isArray(nextParams.argv) || nextParams.argv.length === 0) {
        return await blockOrAudit({
          mode: params.mode,
          toolName,
          ctx: params.ctx,
          session: params.session,
          reason: "exec requires argv (command strings are blocked)",
        });
      }
    }
    if (params.mode === "enforce" && cfg.exec.denyShell) {
      const cmd = typeof nextParams.command === "string" ? nextParams.command : "";
      if (cmd) {
        return await blockOrAudit({
          mode: params.mode,
          toolName,
          ctx: params.ctx,
          session: params.session,
          reason: "exec with command string is blocked (denyShell enabled)",
        });
      }
    }

    const segments = extractExecSegments(nextParams);
    if (!segments.ok) {
      return await blockOrAudit({
        mode: params.mode,
        toolName,
        ctx: params.ctx,
        session: params.session,
        reason: `exec policy could not parse command: ${segments.reason}`,
        details: segments.details,
      });
    }

    const bins = segments.bins.map((b) => normalizeExecBin(b));
    for (const bin of bins) {
      if (cfg.exec.denyBins.some((d) => normalizeExecBin(d) === bin)) {
        return await blockOrAudit({
          mode: params.mode,
          toolName,
          ctx: params.ctx,
          session: params.session,
          reason: `exec bin denied by policy: ${bin}`,
        });
      }
      if (cfg.exec.allowBins && cfg.exec.allowBins.length > 0) {
        const ok = cfg.exec.allowBins.map((v) => normalizeExecBin(v)).includes(bin);
        if (!ok) {
          return await blockOrAudit({
            mode: params.mode,
            toolName,
            ctx: params.ctx,
            session: params.session,
            reason: `exec bin not in allowlist: ${bin}`,
            details: { allow: cfg.exec.allowBins },
          });
        }
      }

      if (cfg.exec.allowPatterns && cfg.exec.allowPatterns.length > 0) {
        const ok = cfg.exec.allowPatterns.some((pattern) => matchesGlobPattern(pattern, bin));
        if (!ok) {
          return await blockOrAudit({
            mode: params.mode,
            toolName,
            ctx: params.ctx,
            session: params.session,
            reason: `exec bin not in allowPatterns: ${bin}`,
            details: { allowPatterns: cfg.exec.allowPatterns },
          });
        }
      }
      if (cfg.exec.denyPatterns && cfg.exec.denyPatterns.length > 0) {
        const hit = cfg.exec.denyPatterns.find((pattern) => matchesGlobPattern(pattern, bin));
        if (hit) {
          return await blockOrAudit({
            mode: params.mode,
            toolName,
            ctx: params.ctx,
            session: params.session,
            reason: `exec bin matches denyPatterns: ${bin}`,
            details: { pattern: hit },
          });
        }
      }
    }

    const active = params.session.activeSkill;
    if (cfg.skills.enforceFrontmatter && active && active.allowedExecBins !== null) {
      const allowed = active.allowedExecBins;
      if (allowed.size === 0) {
        return await blockOrAudit({
          mode: params.mode,
          toolName,
          ctx: params.ctx,
          session: params.session,
          reason: `skill "${active.key}" blocks exec (allowed-exec-bins empty)`,
        });
      }
      for (const bin of bins) {
        const ok = [...allowed].some((pattern) => matchesGlobPattern(pattern, bin));
        if (!ok) {
          return await blockOrAudit({
            mode: params.mode,
            toolName,
            ctx: params.ctx,
            session: params.session,
            reason: `skill "${active.key}" blocks exec bin: ${bin}`,
            details: { allowed: [...allowed] },
          });
        }
      }
    }

    recordObserved(toolName, { execBins: bins });

    // If we changed params (de-shelling or forcing security/ask/host), return a modification.
    const modified = JSON.stringify(nextParams) !== JSON.stringify(params.toolParams);
    if (modified) {
      const entry: AuditEntry = {
        ts: new Date().toISOString(),
        mode: params.mode,
        decision: "modify",
        toolName,
        sessionKey: params.ctx.sessionKey,
        agentId: params.ctx.agentId,
        workspaceDir: params.session.workspaceDir,
        activeSkillKey: params.session.activeSkill?.key,
        details: { params: sanitizeToolParams(toolName, nextParams) },
      };
      await audit(entry);
      return { params: nextParams };
    }

    return null;
  };

  api.on("before_agent_start", (event: PluginBeforeAgentStartEvent, ctx: PluginAgentContext) => {
    const sessionKey = ctx.sessionKey ?? "";
    if (!sessionKey) {
      return;
    }
    const existing = sessions.get(sessionKey) ?? {
      sessionKey,
      agentId: ctx.agentId,
      workspaceDir: ctx.workspaceDir,
      activeSkill: null,
      pendingSkillActivationPath: null,
    };
    existing.agentId = existing.agentId ?? ctx.agentId;
    existing.workspaceDir = existing.workspaceDir ?? ctx.workspaceDir;
    sessions.set(sessionKey, existing);

    // Add a small, explicit note so models know argv is preferred.
    const prepend = [
      "[Safety Harness]",
      `Mode: ${cfg.mode}.`,
      "Prefer shell-free execution: use exec.argv instead of exec.command when possible.",
      "Avoid reading outside the workspace and avoid private IP / localhost URLs.",
    ].join(" ");
    return { systemPrompt: `${prepend}\n\n${event.prompt}` };
  });

  api.on("session_end", (_event, ctx) => {
    sessions.delete(ctx.sessionId);
  });

  api.on("before_tool_call", async (event: PluginBeforeToolCallEvent, ctx: PluginToolContext) => {
    const mode = resolveEffectiveMode();
    if (mode === "off") {
      return;
    }

    const toolName = normalizeToolName(event.toolName);
    const params = isRecord(event.params) ? event.params : {};
    const session = getSession(ctx);

    const isSkillActivationRead =
      toolName === "read" && session.workspaceDir
        ? isReadTargetingSkillMd({ workspaceDir: session.workspaceDir, toolParams: params })
        : false;

    // Tool allow/deny and skill allowed-tools checks first.
    const toolPolicyRes = await enforceToolPolicy({
      mode,
      toolName,
      ctx,
      session,
      isSkillActivationRead,
    });
    if (toolPolicyRes) {
      return toolPolicyRes;
    }

    // Skill activation detection (read SKILL.md).
    if (cfg.skills.trackActiveSkill && toolName === "read" && session.workspaceDir) {
      if (isSkillActivationRead) {
        const rawPath = extractPathParam(params);
        if (rawPath) {
          session.pendingSkillActivationPath = resolveToolPath(session.workspaceDir, rawPath);
        }
      }
    }

    const execRes = await enforceExecPolicy({ mode, toolName, ctx, session, toolParams: params });
    if (execRes) {
      return execRes;
    }
    const fsRes = await enforceFsPolicy({ mode, toolName, ctx, session, toolParams: params });
    if (fsRes) {
      return fsRes;
    }
    const netRes = await enforceNetPolicy({ mode, toolName, ctx, session, toolParams: params });
    if (netRes) {
      return netRes;
    }

    // Audit allow (lightweight).
    await audit({
      ts: new Date().toISOString(),
      mode,
      decision: "allow",
      toolName,
      sessionKey: ctx.sessionKey,
      agentId: ctx.agentId,
      workspaceDir: session.workspaceDir,
      activeSkillKey: session.activeSkill?.key,
      details: { params: sanitizeToolParams(toolName, params) },
    });
    return;
  });

  api.on("after_tool_call", async (event: PluginAfterToolCallEvent, ctx: PluginToolContext) => {
    if (!cfg.skills.trackActiveSkill || !cfg.skills.enforceFrontmatter) {
      return;
    }
    const toolName = normalizeToolName(event.toolName);
    if (toolName !== "read") {
      return;
    }
    const session = getSession(ctx);
    const pending = session.pendingSkillActivationPath;
    if (!pending || !session.workspaceDir) {
      return;
    }
    session.pendingSkillActivationPath = null;
    if (event.error) {
      return;
    }

    // Only activate if we can read + parse the file ourselves (do not trust tool result shape).
    try {
      if (!session.workspaceDir) {
        return;
      }
      const workspaceDir = session.workspaceDir;
      const resolvedTarget = normalizeFsPath(path.resolve(pending));
      if (cfg.fs.workspaceOnly && !isPathInside(workspaceDir, resolvedTarget)) {
        return;
      }
      for (const denyPattern of cfg.fs.deny) {
        if (
          matchWorkspacePolicy({
            workspaceDir,
            pattern: denyPattern,
            resolvedTargetPath: resolvedTarget,
          })
        ) {
          return;
        }
      }

      const skillText = await fs.readFile(pending, "utf8");
      const key = deriveSkillKeyFromPath(pending);
      const next = resolveSkillContract({ key, filePath: pending, skillText });

      const current = session.activeSkill;
      if (current && current.allowedTools !== null) {
        const currentAllowed = current.allowedTools;
        if (next.allowedTools === null) {
          // Do not allow unrestricted skill to replace a restricted one.
          return;
        }
        const nextAllowed = next.allowedTools;
        const broadens = [...nextAllowed].some((t) => !currentAllowed.has(t));
        if (broadens) {
          return;
        }
      }

      session.activeSkill = next;
      await audit({
        ts: new Date().toISOString(),
        mode: cfg.mode,
        decision: "allow",
        toolName: "skill_activate",
        sessionKey: ctx.sessionKey,
        agentId: ctx.agentId,
        workspaceDir: session.workspaceDir,
        activeSkillKey: session.activeSkill?.key,
        details: { filePath: pending },
      });
    } catch (err) {
      api.logger.warn?.(`[safety-harness] failed to activate skill from ${pending}: ${String(err)}`);
    }
  });

  api.registerCommand({
    name: "harness",
    description: "Safety harness status/violations/suggest (plugin)",
    acceptsArgs: true,
    requireAuth: true,
    handler: async (ctx: PluginCommandContext): Promise<PluginCommandResult> => {
      const args = (ctx.args ?? "").trim();
      const sub = (args.split(/\s+/g)[0] ?? "").toLowerCase();
      if (!sub || sub === "help") {
        return {
          text: [
            "Usage:",
            "/harness status",
            "/harness violations",
            "/harness suggest",
          ].join("\n"),
        };
      }
      if (sub === "status") {
        const lines = [
          `mode=${cfg.mode}`,
          `log.enabled=${cfg.log.enabled}`,
          `log.file=${cfg.log.file}`,
          `tools.allow=${toolListToString(cfg.tools.allow)}`,
          `tools.deny=${toolListToString(cfg.tools.deny)}`,
          `exec.deShell=${String(cfg.exec.deShell)}`,
          `exec.requireArgv=${String(cfg.exec.requireArgv)}`,
          `exec.denyShell=${String(cfg.exec.denyShell)}`,
          `exec.forceHost=${cfg.exec.forceHost}`,
          `exec.forceSecurity=${cfg.exec.forceSecurity}`,
          `exec.forceAsk=${cfg.exec.forceAsk}`,
          `fs.workspaceOnly=${String(cfg.fs.workspaceOnly)}`,
          `net.denyPrivateIps=${String(cfg.net.denyPrivateIps)}`,
          `skills.trackActiveSkill=${String(cfg.skills.trackActiveSkill)}`,
          `skills.enforceFrontmatter=${String(cfg.skills.enforceFrontmatter)}`,
        ];
        return { text: lines.join("\n") };
      }
      if (sub === "violations") {
        if (violations.length === 0) {
          return { text: "No violations recorded yet." };
        }
        return { text: violations.map((v) => formatViolation(v)).join("\n") };
      }
      if (sub === "suggest") {
        return {
          text: formatSuggestSnippet({
            tools: Array.from(observed.tools).sort(),
            execBins: Array.from(observed.execBins).sort(),
            fsRead: Array.from(observed.fsRead).sort(),
            fsWrite: Array.from(observed.fsWrite).sort(),
            netHosts: Array.from(observed.netHosts).sort(),
          }),
        };
      }
      return { text: `Unknown subcommand: ${sub}`, isError: true };
    },
  });
}

export const __testing = {
  globToRegExp,
  matchesGlobPattern,
  matchesHostPolicyPattern,
  tokenizeSimpleCommand,
  parseSkillFrontmatter,
  parseStringSet,
  resolveSkillContract,
  isPrivateIpLiteral,
  resolveToolPath,
  isPathInside,
} as const;
