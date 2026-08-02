# LinkedIn post — draft (EN)

> Short, positioning-first. Links to the full Habr write-up + Kaggle dataset + HF model cards.
> Updated 2026-08 with real measured numbers from the distillation campaign.

---

**We trained a cascade of small local models to hunt vulnerabilities in AI applications — and along the way we proved the bottleneck everyone gets wrong.**

With Codex and Claude Code shipping security features, "another AI code reviewer" is a commodity. So we didn't build one.

There's a class of vulnerabilities specific to **AI applications** — RAG data poisoning, vector/embedding egress, system-prompt leakage, excessive agent agency, SSRF via tool-use, sandbox escape. These map to the **OWASP LLM Top-10 (2025)** — yet generalist reviewers find them poorly, because such examples are rare in their training data. Our bare baseline scored **recall 0.00** on three of these classes. Semgrep (SAST) scores **0.00** on AI-native classes across the board.

**What we actually learned (the honest part):**

🔹 **It's data, not model size.** We ran the clean ablation: same recipe, 7B base vs 3B base. The bigger model *regressed* (macro-recall 0.365 vs 0.402). More parameters don't help when the real scarcity is labeled rare-class examples. The lever is the corpus, not the GPU.

🔹 **Consensus labeling works — measured.** A panel of independent, decorrelated judges must agree before a label enters the corpus. Feeding that consensus into the 3B lifted macro-recall **0.402 → 0.431** and broke two classes off the recall-0.00 floor. Direction confirmed.

🔹 **Single-judge labels are noise.** When we folded in labels from one model, the model *regressed* — noisy positives shift the decision boundary. The fix: **consensus** (two or three decorrelated judges must agree). Quality over quantity, proven by a failed run we're happy to show.

🔹 **The ceiling trick: decorrelation.** A distilled student never beats its teacher — but a cascade of *decorrelated* stages (recall-hunter → context-judge → precision-verifier → exec-verifier) does. We measured our stages' error-correlation to find where to diversify. This is the real path past generalist parity.

🔹 **Cheap beats expensive — where it counts.** No single model wins every class, so we route each class to the judge that's actually strong on it. The surprise we didn't expect: on classic web vulns, small **code-tuned** models punch *above* frontier LLMs — at a fraction of the cost. Code models are better at code bugs. Our labeling pipeline got dramatically cheaper without losing quality. *(The exact routing table stays in-house.)*

Everything runs **on-prem, no egress** — a 3B + 8B cascade inside your perimeter. Your code never leaves. And the final stage is an **execution-verified PoC** — we produce a reproducing exploit or discard the finding. A false-positive killer.

Positioning: not a replacement for Claude Code — a **verification layer + reference benchmark** for AI-application security. Pipe a generalist's output through our verifier + executor to cut its false positives.

📄 Full technical deep-dive (RU, with the failures included): 🔬 [Habr link]
📊 Dataset + benchmark: 🔬 [Kaggle link]
🤖 Model cards (weights withheld): 🔬 [Hugging Face link]

#AppSec #LLMSecurity #AISecurity #OWASP #MachineLearning #RedTeam #RAG

---

*Draft. All numbers are real measurements from the training campaign; 🔬 items are links inserted at publication.*
