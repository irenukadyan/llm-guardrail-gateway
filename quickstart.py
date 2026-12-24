"""
Script: quickstart.py
Purpose:
    Demonstrates Policy-as-Code 6-Layer Guardrails, Dynamic Role-to-Group RBAC, and Role-Scoped Caching
    across Healthcare (HIPAA) and Finance AP (PCI-DSS/SOX) using one shared gateway engine.
"""

from python_policy_engine.src import GuardrailGateway

def main():
    print("=== 1. HEALTHCARE HIPAA GUARDRAIL GATEWAY ===")
    hc = GuardrailGateway("policies/healthcare_hipaa.json")
    print("Secret Check:", hc.check_request_and_cache("hospital_1", "auditor", "ME-001", "Use key gsk_abc12345678901234567890")["status"])
    print("Tool RBAC (Receptionist -> Clinical Note):", hc.authorize_tool("receptionist", "lookup_clinical_note")[1])
    print("Allowed Doc Groups (Auditor):", hc.get_allowed_doc_types("auditor"))
    print("Sandboxed Context:\n", hc.prepare_sandboxed_context("Patient SSN: 123-45-6789 | MRN-841277 | HbA1c: 8.3%"))

    print("\n=== 2. HOT-SWAP TO FINANCE PCI/SOX POLICY (ZERO CODE CHANGES) ===")
    fin = GuardrailGateway("policies/finance_pci.json")
    print("Tool RBAC (AP Clerk -> Approve Payout):", fin.authorize_tool("ap_clerk", "approve_payout")[1])
    print("Allowed Doc Groups (AP Clerk):", fin.get_allowed_doc_types("ap_clerk"))
    print("Sandboxed Context:\n", fin.prepare_sandboxed_context("Apex Supply | EIN: 94-3829104 | Routing: 121000358 | Total: $10,500.00"))

if __name__ == "__main__":
    main()
