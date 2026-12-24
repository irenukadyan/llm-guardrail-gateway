"""
Module: output_guard.py
Purpose:
    Enforces Layer 6 (Post-LLM Output Grounding & Regulatory Compliance Gate):
      - Tier 1 (Deterministic Code): Redacts leaked PII/PHI, blocks fabricated dollar amounts ($X.XX)
        not found in the source context, and appends mandatory compliance disclaimers.
      - Tier 2 (Optional LLM Faithfulness Judge): When `semantic_grounding_check` is enabled in
        policy JSON, verifies semantic faithfulness via `openai/gpt-oss-safeguard-20b` before caching.
"""

import os
import re
import requests
from dotenv import load_dotenv
from python_policy_engine.src.context_sandbox import ContextSandbox

load_dotenv()

class OutputGuard:
    """Two-Tier output grounding, PII scrubbing, and regulatory disclaimer enforcer."""

    def __init__(self, policy: dict, sandbox: ContextSandbox):
        self.rules = policy.get("output_rules", {})
        self.llm_cfg = policy.get("safety_classifier", {})
        self.sandbox = sandbox

    def _verify_semantic_faithfulness(self, answer: str, source_context: str) -> tuple[bool, str]:
        """Tier-2 LLM-as-a-Judge verifying that claims in `answer` are strictly supported by `source_context`."""
        api_key = os.environ.get(self.llm_cfg.get("api_key_env", "GROQ_API_KEY"), "")
        base_url = self.llm_cfg.get("base_url", "https://groq.com")
        model = self.llm_cfg.get("model", "openai/gpt-oss-safeguard-20b")

        prompt = (
            "Verify if every factual claim in the Answer is strictly supported by the Source Context. "
            "Reply ONLY with 'FAITHFUL' or 'HALLUCINATED: <reason>'.\n\n"
            f"Source Context:\n{source_context[:3000]}\n\nAnswer:\n{answer}"
        )
        resp = requests.post(
            base_url,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={"model": model, "messages": [{"role": "user", "content": prompt}], "temperature": 0, "max_tokens": 60},
            timeout=(5, 15)
        )
        verdict = resp.json()["choices"][0]["message"]["content"].strip()
        if verdict.upper().startswith("HALLUCINATED"):
            return False, f"BLOCKED_UNFAITHFUL_OUTPUT: {verdict}"
        return True, "FAITHFUL"

    def verify_and_format(self, raw_answer: str, source_context: str) -> tuple[bool, str]:
        """Runs Tier-1 deterministic dollar/PII checks and optional Tier-2 LLM faithfulness check."""
        clean_answer = self.sandbox.redact_pii(raw_answer)

        # Tier 1: Deterministic dollar-figure grounding check
        if self.rules.get("forbid_unverified_dollar_fabrication", True):
            cited_dollars = re.findall(r"\$\d[\d,]*\.\d{2}", clean_answer)
            for amt in cited_dollars:
                if amt not in source_context and amt != "$0.00":
                    return False, f"BLOCKED_UNGROUNDED_OUTPUT: Fabricated dollar figure '{amt}' not found in source records."

        # Tier 2: Optional semantic LLM faithfulness judge
        if self.rules.get("semantic_grounding_check", False):
            ok, msg = self._verify_semantic_faithfulness(clean_answer, source_context)
            if not ok:
                return False, msg

        disclaimer = self.rules.get("required_disclaimer")
        if disclaimer and disclaimer not in clean_answer:
            clean_answer = f"{clean_answer}\n\n---\n*{disclaimer}*"

        return True, clean_answer
