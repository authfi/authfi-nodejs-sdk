/**
 * LangChain.js and LangGraph.js on AuthFI's MCP and AI gateways: the project's MCP tools as
 * LangChain tools, a held call as LangGraph's own `interrupt()` that resumes only on AuthFI's
 * decision, and the credential per request below the tracer.
 *
 * @example
 * const authfi = createLangChain({ source: agent });
 * const client = new Client({ name: 'app', version: '1.0.0' });
 * await client.connect(new StreamableHTTPClientTransport(new URL(authfi.mcpUrl), authfi.transportOptions()));
 * const tools = await authfi.tools(client, 'authfi');
 * const graph = createAgent({ model, tools, checkpointer: new MemorySaver() });
 * let out = await graph.invoke({ messages }, config);
 * while (authfi.pendingApprovals().length > 0) {
 *   await authfi.awaitApprovals(); // AuthFI's decision, not a click in this app
 *   out = await graph.invoke(new Command({ resume: true }), config);
 * }
 *
 * @packageDocumentation
 */

import { getConfig, interrupt } from '@langchain/langgraph';
import { ToolNode } from '@langchain/langgraph/prebuilt';
import { loadMcpTools, type LoadMcpToolsOptions } from '@langchain/mcp-adapters';
import type { StructuredToolInterface } from '@langchain/core/tools';
import { ApprovalPollRefused, ConfigurationError, GatewayTokenRefused } from '../core/errors.js';
import {
  canonicalJson,
  HoldGuard,
  RunGateway,
  type AdapterOptions,
  type Decision,
  type PendingApproval,
} from '../adapters/shared.js';
import { APPROVAL_ARGUMENT, HOLD_MESSAGE, type Gateway, type ToolResult } from '../gateway/gateway.js';

export type { AdapterOptions as LangChainOptions, GatewaySource } from '../adapters/shared.js';

/** The part of an MCP `Client` the adapter uses. Any version of the MCP client has it. */
export interface McpClientLike {
  callTool(
    params: { name: string; arguments?: Record<string, unknown> | undefined; _meta?: unknown },
    ...rest: unknown[]
  ): Promise<unknown>;
}

/** What `interrupt()` carries to the app when a person must approve a call. */
export interface ApprovalInterrupt {
  readonly type: 'authfi.approval';
  readonly tool: string;
  readonly approvalId: string;
  /** The call's name in the adapter, so a new process can adopt it with {@link LangChainAdapter.adoptInterrupts}. */
  readonly callId: string;
  /** The call's arguments as first made. */
  readonly input: unknown;
}

/** The id of the LangGraph task running the tool, or undefined outside a graph. */
function taskIdOf(): string | undefined {
  try {
    const config = getConfig() as
      { configurable?: { __pregel_task_id?: unknown }; executionInfo?: { taskId?: unknown } } | undefined;
    const id = config?.executionInfo?.taskId ?? config?.configurable?.__pregel_task_id;
    return typeof id === 'string' && id !== '' ? id : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The adapter for one agent run on LangChain.js and LangGraph.js. Build one per run with
 * {@link createLangChain}.
 */
export class LangChainAdapter {
  readonly #run: RunGateway;
  readonly #guard: HoldGuard;
  #client: McpClientLike | undefined;
  #ended: GatewayTokenRefused | ApprovalPollRefused | undefined;

  constructor(options: AdapterOptions) {
    this.#run = new RunGateway(options);
    this.#guard = new HoldGuard(this.#run, async (key, input, signal) => {
      if (this.#client === undefined)
        throw new ConfigurationError('pass the MCP client through tools() first');
      const params = { name: key, arguments: input as Record<string, unknown> };
      return (await this.#client.callTool(
        params,
        ...(signal === undefined ? [] : [{ signal }]),
      )) as ToolResult;
    });
  }

  /** The run's id. */
  get runId(): string {
    return this.#run.runId;
  }

  /** The project's MCP gateway, `<issuer>/gateway/mcp`. */
  get mcpUrl(): string {
    return this.#run.gateway.mcpUrl;
  }

  /** A `fetch` for the gateways: see {@link RunGateway.fetch}. */
  get fetch(): typeof fetch {
    return this.#run.fetch;
  }

  /** Attributes to stamp on spans: `authfi.agent_id` and `authfi.run_id`. */
  readonly enrichSpan = (): Record<string, string> => this.#run.enrichSpan();

  /** Settings for `@langchain/openai`'s `configuration`: the AI gateway's model route. */
  openai(): { baseURL: string; apiKey: string; fetch: typeof fetch } {
    return this.#run.openai();
  }

  /** Settings for `@langchain/anthropic`'s `clientOptions`: the AI gateway's model route. */
  anthropic(): { baseURL: string; authToken: string; fetch: typeof fetch } {
    return this.#run.anthropic();
  }

  /** Options for the MCP SDK's `StreamableHTTPClientTransport`: AuthFI's `fetch`, no redirects. */
  transportOptions(): { fetch: typeof fetch } {
    return { fetch: this.#run.fetch };
  }

  /**
   * The MCP tools of the project as LangChain tools, under the gateway's names
   * (`<server>__<tool>`). A refusal is the tool's answer to the model. A call that needs a
   * person's approval pauses the graph with `interrupt()`; a model-written approval id is removed.
   */
  async tools(
    client: McpClientLike & { listTools(...args: never[]): Promise<unknown> },
    serverName = 'authfi',
    options?: LoadMcpToolsOptions,
  ): Promise<StructuredToolInterface[]> {
    if (typeof (client as Partial<McpClientLike> | undefined)?.callTool !== 'function')
      throw new ConfigurationError('tools() takes a connected MCP client');
    this.#client = client;
    const guarded = new Proxy(client, {
      get: (target, prop) => {
        if (prop === 'listTools')
          return async (...args: unknown[]) => {
            const listed = (await (target.listTools as (...a: unknown[]) => Promise<unknown>).apply(
              target,
              args,
            )) as { tools?: Parameters<Gateway['offerable']>[0][] };
            // A tool the gateway says is never allowed to this agent is not offered to the model.
            return Array.isArray(listed.tools)
              ? { ...listed, tools: listed.tools.filter((t) => this.#run.gateway.offerable(t)) }
              : listed;
          };
        if (prop === 'callTool')
          return (params: Parameters<McpClientLike['callTool']>[0], ...rest: unknown[]) =>
            this.#callTool(params, rest);
        const value: unknown = Reflect.get(target, prop, target);
        return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value;
      },
    });
    return loadMcpTools(
      serverName,
      guarded as unknown as Parameters<typeof loadMcpTools>[1],
      options,
    ) as Promise<StructuredToolInterface[]>;
  }

  /**
   * The error that ended this run: the gateway refused the agent's token (revoked, suspended, expired) or AuthFI
   * would not say where an approval stands. LangGraph's `ToolNode` turns a tool's error into a message the model
   * reads and the run goes on; {@link LangChainAdapter.toolNode} ends the run with this error instead.
   */
  get ended(): Error | undefined {
    return this.#ended;
  }

  /**
   * A `ToolNode` that ends the run when AuthFI refuses the agent's token, as the other adapters do. Every other tool
   * error is still the model's to read. Use it where you would use `new ToolNode(tools)`; `createAgent` builds its own,
   * so with it check {@link LangChainAdapter.ended} after each step.
   */
  toolNode(
    tools: ConstructorParameters<typeof ToolNode>[0],
    options?: ConstructorParameters<typeof ToolNode>[1],
  ): ToolNode {
    const ended = (): Error | undefined => this.#ended;
    return new (class extends ToolNode {
      protected override async runTool(...args: Parameters<ToolNode['runTool']>) {
        const out = await super.runTool(...args);
        const refused = ended();
        if (refused !== undefined) throw refused;
        return out;
      }
    })(tools, options);
  }

  async #callTool(params: Parameters<McpClientLike['callTool']>[0], rest: unknown[]): Promise<ToolResult> {
    try {
      return await this.#callGuarded(params, rest);
    } catch (e) {
      if (e instanceof GatewayTokenRefused || e instanceof ApprovalPollRefused) this.#ended ??= e;
      throw e;
    }
  }

  async #callGuarded(params: Parameters<McpClientLike['callTool']>[0], rest: unknown[]): Promise<ToolResult> {
    const input = params.arguments ?? {};
    const options = rest[0] as { signal?: AbortSignal } | undefined;
    // A graph step runs again from its start when it resumes after a pause, so a call is named by the
    // step's task and what it asked: the tools that already ran in that step get their answer back
    // instead of running twice. Outside a graph there is no pause, and a call is named by what it asked.
    const taskId = taskIdOf();
    const asked = `${params.name} ${canonicalJson(input)}`;
    const id = taskId === undefined ? asked : `${taskId} ${asked}`;
    const entry = await this.#guard.begin(id, params.name, input, options?.signal);
    if (entry.status === 'pending' && entry.approvalId !== undefined && this.#run.waitInTool) {
      // Waits here for AuthFI's decision and lets the tool answer it: the graph is not paused for the app.
      await this.#guard.settle(id, options?.signal);
    } else if (entry.status === 'pending' && entry.approvalId !== undefined) {
      // Pauses the graph; when it resumes the node runs again and interrupt() returns, and only the gateway decides.
      interrupt({
        type: 'authfi.approval',
        tool: params.name,
        approvalId: entry.approvalId,
        callId: id,
        input,
      } satisfies ApprovalInterrupt);
    }
    const result = await this.#guard.answer(id, params.name, input, options?.signal);
    if (taskId === undefined && entry.status !== 'pending') this.#guard.forget(id);
    return result;
  }

  /** The calls that wait on a person's approval in AuthFI. */
  pendingApprovals(): PendingApproval[] {
    return this.#guard.pending();
  }

  /**
   * Remembers the calls a graph was paused on by another process. `interrupts` are the `value`s of the saved
   * graph's pending interrupts (`(await graph.getState(config)).tasks[].interrupts[]`); the approval id comes from
   * the checkpoint, so it lives only in LangGraph's own state. Call it before resuming in the new process.
   */
  adoptInterrupts(interrupts: readonly unknown[]): void {
    for (const v of interrupts) {
      const i = v as Partial<ApprovalInterrupt> | null;
      if (
        i?.type !== 'authfi.approval' ||
        typeof i.approvalId !== 'string' ||
        typeof i.callId !== 'string' ||
        typeof i.tool !== 'string'
      )
        continue;
      this.#guard.restore([{ id: i.callId, tool: i.tool, approvalId: i.approvalId, input: i.input }]);
    }
  }

  /**
   * Waits for AuthFI's decision on every pending call, asking the gateway again each poll
   * interval. Resume the graph afterwards: the resumed tool asks the gateway once more, so a call
   * still undecided is answered "waiting", never run.
   */
  async awaitApprovals(
    options: {
      signal?: AbortSignal | undefined;
      timeoutMs?: number | undefined;
      sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
    } = {},
  ): Promise<Map<string, Decision>> {
    return this.#guard.wait(undefined, options);
  }

  /** How many tool calls the adapter remembers right now. */
  get remembered(): number {
    return this.#guard.remembered;
  }
}

/** The LangChain.js adapter for one agent run. */
export function createLangChain(options: AdapterOptions): LangChainAdapter {
  return new LangChainAdapter(options);
}

export { APPROVAL_ARGUMENT, HOLD_MESSAGE };
