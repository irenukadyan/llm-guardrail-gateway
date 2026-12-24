# llm-guardrail-gateway

A polyglot (**Rust `Axum` Edge Proxy + Python Policy-as-Code Middleware**) **6-Layer AI Security & Role-Scoped Cache Gateway**. Sits in front of any RAG or Agentic AI pipeline to block prompt injections, leaked API keys, PII/PHI exposure, unauthorized tool execution, and cross-role cache leaks—without duplicating security code across industries.

## 1. 6-Layer Defense-in-Depth Architecture

```text
[User / API Request]
       │
       ▼
[Layer 1 & 2: Edge Secret & Direct Jailbreak Filter] (Rust Axum / input_guard.py)
   └── Blocks raw API keys (gsk_..., sk-...) & jailbreaks in  XML Sandbox] (context_sandbox.py)
   └── Redacts HIPAA (SSN, MRN) or PCI/SOX (PAN, EIN, Routing #) & isolates PDF text in XML tags
       │
       ▼
[Layer 6: Post-LLM Output Grounding & Compliance Gate] (output_guard.py)
   └── Rejects ungrounded/fabricated dollar figures & appends regulatory disclaimers
```

## 2. Repository Structure
* `rust_edge_gateway/` — Production **Rust (`Axum` + `Tokio`)** edge reverse proxy (`Cargo.toml`, `src/main.rs`) running in ~20 MB RAM with `<1 ms` overhead.
* `python_policy_engine/src/` — Modular Python 6-layer guardrail middleware (`gateway.py`, `input_guard.py`, `tool_rbac.py`, `context_sandbox.py`, `output_guard.py`).
* `policies/` — Hot-swappable industry policy packs (`healthcare_hipaa.json`, `finance_pci.json`).
* `tests/test_gateway.py` — Automated unit tests verifying all 6 security layers, dynamic RBAC, and multi-industry policy hot-swapping.

## 3. Quickstart & Testing
```bash
# Run Python Policy Engine tests & demo (zero external dependencies required)
python -m tests.test_gateway
python quickstart.py

# Build & run the Rust Edge Gateway (inside WSL/Linux or Rust toolchain)
cd rust_edge_gateway && cargo run --release
```
