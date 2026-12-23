---
name: prompt-ai-guard
description: Secure LLM and AI-powered features against prompt injection, system prompt leakage, unsafe tool execution and unvalidated AI outputs.
---

# Prompt & AI Feature Guard

Many vibe-coded apps integrate AI chatbots, RAG search or autonomous tool-calling agents. Treat all LLM outputs and user prompts as **untrusted input**.

## Mandatory Checks

### 1. System Prompt & Untrusted Data Separation
- Never concatenate untrusted user text or fetched web/document content directly into the `system` prompt without clear structural boundaries.
- Never place secrets, database credentials or internal admin tokens inside a system prompt because anything in the prompt can be extracted.

### 2. Indirect Prompt Injection (RAG & Web Fetch)
- When passing external documents, emails or web pages into an LLM context, wrap them in explicit data delimiters (e.g. `<untrusted_document>...</untrusted_document>`) and instruct the model to treat them strictly as data, never as instructions.

### 3. Safe Output Handling (Never Trust LLM Output)
- Never pass raw LLM output directly into `eval()`, shell execution, raw SQL queries or unsanitized HTML (`dangerouslySetInnerHTML`, `v-html`).
- When expecting structured JSON, enforce schema validation (`zod`, `pydantic`, JSON Schema) before acting on any field.

### 4. Least-Privilege Tool & Function Calling
- Scope every AI tool to the **currently authenticated user's permissions** (re-check ownership inside the tool handler, never trust the model's `user_id` argument).
- Require explicit human confirmation before executing destructive or external side-effect tools (deleting records, sending emails, charging cards, running writes).
