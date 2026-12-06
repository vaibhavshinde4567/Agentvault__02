"""AgentVault MCP Python SDK Adapter calling the same Runtime Security Gateway."""

from __future__ import annotations

from typing import Any
from app.main import GatewayInvokeBody, gateway_invoke


def mcp_call_tool(tool_name: str, arguments: dict[str, Any], bearer_token: str) -> dict[str, Any]:
    """Every MCP tool routes through the exact same gateway_invoke endpoint."""
    mapping = {
        "agentvault.search_products": "product_search",
        "agentvault.compare_products": "product_compare",
        "agentvault.add_to_cart": "cart_add",
        "agentvault.purchase_simulated": "purchase_simulated",
        "agentvault.read_personal_data": "personal_data_read",
    }
    internal_tool = mapping.get(tool_name, tool_name)
    return gateway_invoke(GatewayInvokeBody(tool=internal_tool, arguments=arguments), authorization=f"Bearer {bearer_token}")
