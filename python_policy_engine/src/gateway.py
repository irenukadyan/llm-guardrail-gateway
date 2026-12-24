"""
Module: gateway.py
Purpose:
    Unified 6-Layer Policy-as-Code Guardrail, Dynamic ABAC/RBAC Resolver & Role-Scoped Cache Gateway.
    Hot-swaps between industry policies (`healthcare_hipaa.json` vs. `finance_pci.json`)
    without modifying any core security logic.
"""

import json
import time
import hashlib
import sqlite3
from pathlib import Path
from python_policy_engine.src.input_guard import InputGuard
from python_policy_engine.src.tool_rbac import ToolRBACEnforcer
from python_policy_engine.src.context_sandbox import ContextSandbox
from python_policy_engine.src.output_guard import OutputGuard

class GuardrailGateway:
    """Orchestrates all 6 security layers, dynamic RBAC/ABAC resolution, and role-scoped response caching."""

    def __init__(self, policy_path: str, cache_db_path: str = "output/gateway_cache.db"):
        self.policy = json.loads(Path(policy_path).read_text(encoding="utf-8"))
        self.domain = self.policy["domain"]
        self.input_guard = InputGuard(self.policy)
        self.rbac = ToolRBACEnforcer(self.policy)
        self.sandbox = ContextSandbox(self.policy)
        self.output_guard = OutputGuard(self.policy, self.sandbox)

        self.db_path = Path(cache_db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_cache_db()

    def _init_cache_db(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE IF NOT EXISTS role_cache (cache_key TEXT PRIMARY KEY, answer TEXT)")
        conn.commit()
        conn.close()

    def _cache_key(self, tenant_id: str, user_role: str, entity_id: str, prompt: str) -> str:
        raw = f"{self.domain}|{tenant_id}|{user_role}|{entity_id}|{prompt.strip().lower()}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def check_request_and_cache(self, tenant_id: str, user_role: str, entity_id: str, prompt: str) -> dict:
        """Runs Layers 1 & 2 (Input/Secret Guard) followed by SHA-256 Role-Scoped Cache lookup."""
        start = time.perf_counter()
        ok, status = self.input_guard.inspect(prompt)
        if not ok:
            return {"allowed": False, "cache_hit": False, "status": status, "answer": status}

        key = self._cache_key(tenant_id, user_role, entity_id, prompt)
        conn = sqlite3.connect(self.db_path)
        cur = conn.cursor()
        cur.execute("SELECT answer FROM role_cache WHERE cache_key = ?", (key,))
        row = cur.fetchone()
        conn.close()

        if row:
            ms = (time.perf_counter() - start) * 1000
            return {"allowed": True, "cache_hit": True, "status": f"CACHE_HIT ({ms:.2f} ms)", "answer": row[0]}

        return {"allowed": True, "cache_hit": False, "status": "CACHE_MISS_PROCEED", "answer": None}

    def authorize_tool(self, user_role: str, tool_name: str) -> tuple[bool, str]:
        """Runs Layer 3a: Checks tool-level RBAC allowlist."""
        return self.rbac.authorize(user_role, tool_name)

    def get_allowed_doc_types(self, user_role: str) -> list[str]:
        """Runs Layer 3b: Resolves dynamic document-group permissions for downstream RAG retrieval."""
        return self.rbac.get_allowed_doc_types(user_role)

    def prepare_sandboxed_context(self, retrieved_docs: str) -> str:
        """Runs Layers 4 & 5: Redacts PII/PHI and isolates external text in `<untrusted_document>` XML tags."""
        return self.sandbox.wrap_untrusted_context(retrieved_docs)

    def finalize_and_cache_response(self, tenant_id: str, user_role: str, entity_id: str,
                                    prompt: str, llm_response: str, source_context: str) -> dict:
        """Runs Layer 6: Verifies dollar grounding, appends regulatory disclaimers, and caches per role."""
        ok, final_text = self.output_guard.verify_and_format(llm_response, source_context)
        if not ok:
            return {"allowed": False, "status": final_text, "answer": final_text}

        key = self._cache_key(tenant_id, user_role, entity_id, prompt)
        conn = sqlite3.connect(self.db_path)
        conn.execute("INSERT OR REPLACE INTO role_cache VALUES (?, ?)", (key, final_text))
        conn.commit()
        conn.close()
        return {"allowed": True, "status": "VERIFIED_AND_CACHED", "answer": final_text}
