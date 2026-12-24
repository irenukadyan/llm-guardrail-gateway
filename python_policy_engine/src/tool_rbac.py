"""
Module: tool_rbac.py
Purpose:
    Enforces Layer 3 (Dynamic RBAC / ABAC Policy Resolution):
      1. `authorize_tool()`: Checks whether `user_role` is allowed to invoke a specific MCP/agent tool.
      2. `get_allowed_doc_types()`: Resolves which document groups (`doc_type`) `user_role` can view,
         enabling instant admin permission updates without re-indexing vector chunks.
"""

class ToolRBACEnforcer:
    """Central Policy Authority for tool permissions and dynamic document-group access."""

    def __init__(self, policy: dict):
        self.policy = policy
        self.tool_permissions: dict[str, list[str]] = policy.get("rbac_tool_permissions", {})
        self.doc_permissions: dict[str, list[str]] = policy.get("role_doc_permissions", {})

    def authorize(self, user_role: str, tool_name: str) -> tuple[bool, str]:
        """Checks role-to-tool allowlist before tool execution."""
        allowed_tools = self.tool_permissions.get(user_role, [])
        if tool_name in allowed_tools:
            return True, f"RBAC_ALLOWED: Role '{user_role}' authorized for '{tool_name}'."
        return False, f"RBAC_DENIED: Role '{user_role}' is NOT permitted to execute '{tool_name}'."

    def get_allowed_doc_types(self, user_role: str) -> list[str]:
        """Returns permitted document groups for `user_role` so vector chunks stay immutable."""
        return self.doc_permissions.get(user_role, [])
