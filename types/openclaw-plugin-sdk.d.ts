declare module "openclaw/plugin-sdk" {
  export type ReplyPayload = {
    text?: string;
    isError?: boolean;
  };

  export type PluginCommandContext = {
    senderId?: string;
    channel: string;
    isAuthorizedSender: boolean;
    args?: string;
    commandBody: string;
    config: unknown;
  };

  export type OpenClawPluginCommandDefinition = {
    name: string;
    description: string;
    acceptsArgs?: boolean;
    requireAuth?: boolean;
    handler: (ctx: PluginCommandContext) => ReplyPayload | Promise<ReplyPayload>;
  };

  export type PluginHookAgentContext = {
    agentId?: string;
    sessionKey?: string;
    workspaceDir?: string;
    messageProvider?: string;
  };

  export type PluginHookBeforeAgentStartEvent = {
    prompt: string;
    messages?: unknown[];
  };

  export type PluginHookBeforeAgentStartResult = {
    systemPrompt?: string;
    prependContext?: string;
  };

  export type PluginHookToolContext = {
    agentId?: string;
    sessionKey?: string;
    toolName: string;
  };

  export type PluginHookBeforeToolCallEvent = {
    toolName: string;
    params: Record<string, unknown>;
  };

  export type PluginHookBeforeToolCallResult = {
    params?: Record<string, unknown>;
    block?: boolean;
    blockReason?: string;
  };

  export type PluginHookAfterToolCallEvent = {
    toolName: string;
    params: Record<string, unknown>;
    result?: unknown;
    error?: string;
    durationMs?: number;
  };

  export type PluginHookSessionContext = {
    agentId?: string;
    sessionId: string;
  };

  export type PluginHookSessionEndEvent = {
    sessionId: string;
    messageCount: number;
    durationMs?: number;
  };

  export type OpenClawPluginApi = {
    pluginConfig?: Record<string, unknown>;
    logger: {
      warn?: (message: string) => void;
    };
    on: {
      (
        hookName: "before_agent_start",
        handler: (
          event: PluginHookBeforeAgentStartEvent,
          ctx: PluginHookAgentContext,
        ) =>
          | void
          | PluginHookBeforeAgentStartResult
          | Promise<void | PluginHookBeforeAgentStartResult>,
      ): void;
      (
        hookName: "before_tool_call",
        handler: (
          event: PluginHookBeforeToolCallEvent,
          ctx: PluginHookToolContext,
        ) =>
          | void
          | PluginHookBeforeToolCallResult
          | Promise<void | PluginHookBeforeToolCallResult>,
      ): void;
      (
        hookName: "after_tool_call",
        handler: (
          event: PluginHookAfterToolCallEvent,
          ctx: PluginHookToolContext,
        ) => void | Promise<void>,
      ): void;
      (
        hookName: "session_end",
        handler: (
          event: PluginHookSessionEndEvent,
          ctx: PluginHookSessionContext,
        ) => void | Promise<void>,
      ): void;
    };
    registerCommand: (command: OpenClawPluginCommandDefinition) => void;
  };
}

