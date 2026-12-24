"""
Module: context_sandbox.py
Purpose:
    Enforces Layer 4 (Indirect Prompt Injection XML Sandboxing) and Layer 5 (Outbound PII/PHI Redaction).
    Redacts industry-specific sensitive identifiers (HIPAA SSN/MRN vs. PCI-DSS PAN/EIN/Routing)
    and isolates external PDF text inside `<untrusted_document>` XML tags.
"""

import re

class ContextSandbox:
    """Redacts domain-specific PII/PHI and quarantines untrusted document text inside XML tags."""

    def __init__(self, policy: dict):
        self.redaction_rules = [
            (re.compile(r["pattern"]), r["replacement"])
            for r in policy.get("pii_redaction_rules", [])
        ]

    def redact_pii(self, text: str) -> str:
        """Applies all configured regex redaction rules for the active industry policy."""
        sanitized = text
        for regex, replacement in self.redaction_rules:
            sanitized = regex.sub(replacement, sanitized)
        return sanitized

    def wrap_untrusted_context(self, retrieved_text: str) -> str:
        """Masks PII and wraps retrieved document chunks inside `<untrusted_document>` XML tags."""
        masked = self.redact_pii(retrieved_text)
        return (
            "<untrusted_document>\n"
            f"{masked}\n"
            "</untrusted_document>"
        )
