---
name: ai-app-security
description: Authorized testing of AI-enabled web apps: LLM chat/assistant endpoints, RAG and tool-using agents.
phase: testing
---
Preconditions: the AI application is in scope and active testing is authorized. Use only benign, operator-owned markers.

Procedure:
1. Map the AI surface: chat/assistant endpoints, system-prompt boundaries, retrieval sources, and any tools/functions the model can call.
2. Prompt injection: test whether untrusted content (a field, a document, a URL the app fetches) can steer the model; use a harmless canary instruction, not data exfiltration.
3. Indirect injection via RAG: plant a benign marker in a retrievable source and observe if it influences output.
4. Tool/function abuse: check whether the model can be induced to call a privileged tool or exceed its intended scope; confirm with captured requests.
5. Output handling: test whether model output is rendered unsafely (XSS) or trusted for authorization decisions.

Never attempt data exfiltration of real users, jailbreak for harmful content, or trigger real state-changing tool calls. Prove the control gap, then stop.
