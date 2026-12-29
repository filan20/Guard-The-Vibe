---
name: regex-dos-guard
description: Detect Regular Expression Denial of Service (ReDoS), user-controlled dynamic RegExp construction, nested quantifiers and algorithmic memory/CPU exhaustion in image resizing or JSON parsing.
---

# ReDoS & Algorithmic Complexity Guard

AI assistants love generating intricate custom regexes for emails, URLs, slugs, and Markdown parsing—often introducing catastrophic backtracking (**ReDoS**) that freezes a Node.js event loop or Python worker for minutes on a single 40-character request.

## When to Activate
- Any codebase defining custom regex validators, constructing dynamic `new RegExp(...)` / `re.compile(...)`, parsing arbitrary Markdown/JSON, or exposing dynamic image-resize parameters (`?w=&h=`).

## Mandatory Checks

### 1. Never Pass Raw User Input into `RegExp` / `re.compile`
- **Vulnerable:** `const re = new RegExp(req.query.search, "i");`
- **Secure:** Use literal substring search (`str.toLowerCase().includes(...)`), escape regex metacharacters (`str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")`), and enforce a strict max length (e.g. `<= 100` chars).

### 2. Eliminate Catastrophic Backtracking (Nested Quantifiers)
Audit custom regexes for nested quantifiers (`(a+)+`, `(\w+)+`, `([a-zA-Z0-9._-]+)+`, `(.*a){10}`) and overlapping alternations:
- **Vulnerable:** `const slugRe = /^([a-z0-9]+)+$/;`
- **Secure:** Flatten quantifiers (`^[a-z0-9]+$`), enforce input length limits *before* matching, or use battle-tested parsers (`validator`, `zod`, `email-validator`, `re2`).

### 3. Guard Image Resizing, Zip & Recursive Parsing Limits
- Clamp dynamic image transformation dimensions (`sharp`, `Pillow`, Next/custom `/api/image`) to safe bounds (e.g. `width <= 2048`, `height <= 2048`) to prevent OOM crashes from `?w=99999&h=99999`.
- Cap recursion depth on nested JSON/tree payloads and limit array lengths in batch endpoints.

## Mapped Scanner Rules
- `GTV-040` (`HIGH`): User-controlled dynamic `new RegExp(req...)` / `re.compile(request...)` or nested-quantifier ReDoS regex literal

## Verification Checklist
- [ ] Zero user-controlled strings are passed unescaped into `RegExp` or `re.compile`
- [ ] Custom regexes contain no nested quantifiers and enforce max input length before matching
- [ ] Image resizing, batch arrays, and recursive parsers enforce strict upper bounds
