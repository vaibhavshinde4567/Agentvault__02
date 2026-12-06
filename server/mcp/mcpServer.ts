import type { DatabaseSync } from 'node:sqlite';
import { verifyAgentCredentialOrToken } from '../services/identityService.ts';
import { invokeToolThroughGateway } from '../services/gatewayService.ts';
import { listRegisteredTools } from '../tools/toolRegistry.ts';

export interface McpJsonRpcRequest {
  jsonrpc: '2.0';
  id: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const MCP_TOOL_NAME_MAP: Record<string, string> = {
  'agentvault.search_products': 'product_search',
  'agentvault.compare_products': 'product_compare',
  'agentvault.add_to_cart': 'cart_add',
  'agentvault.purchase_simulated': 'purchase_simulated',
  'agentvault.read_personal_data': 'personal_data_read',
  'agentvault.delegate_agent': 'agent_delegate',
  'agentvault.public_web_search': 'public_web_search',
  'agentvault.public_web_scrape': 'public_web_scrape',
  'agentvault.vault_use_credential': 'vault_use_credential',
};

const REVERSE_MCP_MAP: Record<string, string> = Object.fromEntries(
  Object.entries(MCP_TOOL_NAME_MAP).map(([mcpName, toolName]) => [toolName, mcpName])
);

/**
 * MCP JSON-RPC 2.0 handler.
 * Every MCP tool invocation calls the EXACT SAME Runtime Security Gateway (`invokeToolThroughGateway`)
 * used by REST—MCP is an adapter, never a bypass.
 */
export async function handleMcpRequest(
  db: DatabaseSync,
  rpc: McpJsonRpcRequest,
  authHeader?: string
): Promise<Record<string, unknown>> {
  const id = rpc.id ?? null;
  if (rpc.jsonrpc !== '2.0' || typeof rpc.method !== 'string') {
    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request.' },
    };
  }

  if (rpc.method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2026-07-28',
        serverInfo: {
          name: 'agentvault-mcp-gateway',
          version: '2.0.0',
          transport: 'stateless-http',
        },
        capabilities: {
          tools: { listChanged: false },
        },
      },
    };
  }

  if (rpc.method === 'tools/list') {
    const tools = listRegisteredTools(db)
      .filter((t) => t.enabled)
      .map((t) => ({
        name: REVERSE_MCP_MAP[t.name] ?? `agentvault.${t.name}`,
        description: `AgentVault protected tool (${t.required_scope}, risk=${t.risk_class}). Enforced via Runtime Security Gateway.`,
        inputSchema: t.schema,
      }));
    return {
      jsonrpc: '2.0',
      id,
      result: { tools },
    };
  }

  if (rpc.method === 'tools/call') {
    if (!authHeader) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32001, message: 'Unauthorized: Bearer agent token or API key required for MCP tools/call.' },
      };
    }

    const authRes = verifyAgentCredentialOrToken(db, authHeader);
    if (!authRes.ok) {
      return {
        jsonrpc: '2.0',
        id,
        error: {
          code: -32001,
          message: authRes.message,
          data: { reason_code: authRes.reason_code },
        },
      };
    }

    const params = rpc.params ?? {};
    const mcpToolName = String(params.name ?? '');
    const internalToolName = MCP_TOOL_NAME_MAP[mcpToolName] ?? mcpToolName;
    const rawArgs = (params.arguments && typeof params.arguments === 'object' ? params.arguments : {}) as Record<
      string,
      unknown
    >;
    const idempotencyKey = typeof params.idempotency_key === 'string' ? params.idempotency_key : undefined;

    const gatewayDecision = await invokeToolThroughGateway(db, {
      authenticated_agent_id: authRes.agent.id,
      owner_user_id: authRes.agent.owner_user_id,
      tool: internalToolName,
      arguments: rawArgs,
      idempotency_key: idempotencyKey,
      channel: 'MCP',
    });

    return {
      jsonrpc: '2.0',
      id,
      result: {
        isError: gatewayDecision.status === 'BLOCKED' || gatewayDecision.status === 'REVOKED' || gatewayDecision.status === 'FAILED',
        structuredContent: gatewayDecision,
        content: [
          {
            type: 'text',
            text: JSON.stringify(gatewayDecision),
          },
        ],
      },
    };
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Unsupported MCP method '${rpc.method}'.` },
  };
}
