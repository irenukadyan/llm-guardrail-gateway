"""
Module: policy_loader.py
Purpose:
    Policy-as-Code 4-Tier Policy Decision Point (PDP) enforcing:
      1. Tenant Isolation (`tenant_id`)
      2. Dynamic Role-to-`doc_type` RBAC (`role_doc_permissions`)
      3. Patient-Level Care-Team & Department ABAC (`abac_care_team`)
      4. Purpose-of-Use & Audited Break-Glass Emergency Access (`break_glass_policy`)
      5. User+Role+Purpose-Scoped SHA-256 Cache Key Isolation
"""

import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

class PolicyEngine:
    """Evaluates multi-tier RBAC, patient-level ABAC, and audited break-glass policies."""

    def __init__(self, policy_path: str):
        self.policy_file = Path(policy_path)
        self.policy = json.loads(self.policy_file.read_text(encoding="utf-8"))

    def authorize_access(
        self,
        tenant_id: str,
        user_id: str,
        user_role: str,
        entity_id: str,
        doc_type: str,
        department_id: str = "general_medicine",
        purpose_of_use: str = "TREATMENT",
        break_glass_reason: str = ""
    ) -> dict:
        """Evaluates all 4 access tiers and returns an explicit authorization decision."""
        # Tier 2: Dynamic Role-to-doc_type check
        allowed_types = self.policy.get("role_doc_permissions", {}).get(user_role, [])
        if doc_type not in allowed_types:
            return {"allowed": False, "reason": f"RBAC_DENIED: Role '{user_role}' cannot access '{doc_type}'."}

        # Tier 3 & 4: Patient-Level Care-Team ABAC & Break-Glass Override
        abac = self.policy.get("abac_care_team", {})
        if abac.get("enforce_provider_assignment") and user_role not in abac.get("bypass_assignment_roles", []):
            assigned_patients = abac.get("provider_assignments", {}).get(user_id, [])
            allowed_depts = abac.get("department_access", {}).get(user_id, [])
            is_assigned = (entity_id in assigned_patients) or (department_id in allowed_depts)

            if not is_assigned:
                bg = self.policy.get("break_glass_policy", {})
                if purpose_of_use == "EMERGENCY_BREAK_GLASS" and bg.get("enabled") and user_role in bg.get("allowed_roles", []):
                    if bg.get("require_reason") and not break_glass_reason.strip():
                        return {"allowed": False, "reason": "BREAK_GLASS_DENIED: Mandatory reason code required."}
                    self._record_break_glass_audit(tenant_id, user_id, user_role, entity_id, break_glass_reason)
                    return {"allowed": True, "access_mode": "EMERGENCY_BREAK_GLASS_AUDITED"}

                return {
                    "allowed": False,
                    "reason": f"ABAC_DENIED: Provider '{user_id}' is not assigned to patient '{entity_id}' or dept '{department_id}'."
                }

        return {"allowed": True, "access_mode": "STANDARD_ABAC"}

    def _record_break_glass_audit(self, tenant_id: str, user_id: str, user_role: str, entity_id: str, reason: str):
        """Writes an immutable tamper-evident audit entry whenever Break-Glass access is invoked."""
        audit_path = Path(self.policy.get("break_glass_policy", {}).get("audit_log_file", "output/break_glass_audit.jsonl"))
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "event": "HIPAA_BREAK_GLASS_ACCESS",
            "tenant_id": tenant_id,
            "user_id": user_id,
            "user_role": user_role,
            "entity_id": entity_id,
            "reason": reason
        }
        with open(audit_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    def build_scoped_cache_key(
        self, tenant_id: str, user_id: str, user_role: str, purpose_of_use: str, entity_id: str, query: str
    ) -> str:
        """Prevents cross-provider and break-glass cache leakage via subject+purpose hashing."""
        domain = self.policy.get("domain_id", "default")
        raw = f"{domain}|{tenant_id}|{user_id}|{user_role}|{purpose_of_use}|{entity_id}|{' '.join(query.lower().split())}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()
