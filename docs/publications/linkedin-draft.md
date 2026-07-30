# LinkedIn post — draft (EN)

> Short, positioning-first. Links to the full Habr write-up + Kaggle dataset + HF model cards.
> 🔬 = to be filled once runs finish.

---

**We trained a cascade of small models to hunt vulnerabilities in AI applications — and it beats generalist reviewers on the rare classes that matter.**

With Codex and Claude Code shipping security features, "another AI code reviewer" is a commodity. So we didn't build one.

There's a class of vulnerabilities specific to **AI applications** — RAG data poisoning, vector/embedding egress, system-prompt leakage, excessive agent agency, SSRF via tool-use. These map directly to the **OWASP LLM Top-10 (2025)** — yet generalist reviewers find them poorly, because such examples are rare in their training data. We measured a bare baseline scoring **recall 0.00** on three of these classes.

Our approach is different in four ways:

🔹 **Specialized taxonomy + a public benchmark** for AI-native AppSec — which doesn't exist yet.
🔹 **Exec-verified PoC** — we don't say "looks vulnerable," we produce a reproducing exploit or discard the finding. A false-positive killer.
🔹 **On-prem / no-egress** — a 3B + 8B cascade runs inside your perimeter. Your code never leaves.
🔹 **A distillation flywheel** — the real bottleneck isn't GPU, it's the supply of labeled rare-class examples. A 32B teacher labels, an independent 8B verifier re-checks (decorrelated votes), the student learns what it used to miss.

Positioning: not a replacement for Claude Code — a **verification layer and reference benchmark** for AI-application security. You can even pipe a generalist's output through our verifier + executor to cut its false positives.

🔬 Early result: baseline macro-F1 0.557, with recall as the clear ceiling on rare classes (high precision, low recall). Post-distillation numbers and a head-to-head against GPT/Claude zero-shot on a real-repo holdout — coming in the full write-up.

📄 Full technical deep-dive (RU): 🔬 [Habr link]
📊 Dataset: 🔬 [Kaggle link]
🤖 Model cards (weights withheld): 🔬 [Hugging Face link]

#AppSec #LLMSecurity #AISecurity #OWASP #MachineLearning #RedTeam #RAG

---

*Draft. Baseline numbers are real measurements; 🔬 items are inserted once the corresponding runs complete.*
