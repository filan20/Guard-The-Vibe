---
name: injection-xss-guard
description: Detect and fix SQL injection, NoSQL injection, OS command injection, unsafe eval, XSS and CSRF vulnerabilities in vibe-coded apps.
---

# Injection & XSS Guard

When AI assistants debug failing queries or render dynamic HTML quickly, they frequently introduce string interpolation into SQL, shell commands or DOM sinks.

## Mandatory Checks

### 1. SQL & NoSQL Injection
- Flag any raw SQL built with string concatenation, template literals or Python f-strings (`f"SELECT ... {user_input}"`, `` `SELECT ... ${id}` ``, `cursor.execute("..." + x)`).
- Replace with parameterized queries (`$1`, `?`, `%s` bound params) or safe ORM query builders.
- For MongoDB/Mongoose, reject raw object operators (`$ne`, `$gt`, `$where`) from untrusted `req.body` by validating input types strictly (e.g. `zod`, `pydantic`) to enforce strings where strings are expected.

### 2. Command Injection & Dynamic Code Execution
- Flag `eval(`, `new Function(`, `exec(`, `os.system(`, `subprocess.*(..., shell=True)` and Node `child_process.exec(...)` receiving user-controlled strings.
- Replace with `execFile` / `subprocess.run([...], shell=False)` using argument arrays and strict allowlists.

### 3. Cross-Site Scripting (XSS)
- Audit every raw HTML sink:
  - React / Next.js: `dangerouslySetInnerHTML`
  - Vue: `v-html`
  - Vanilla JS: `.innerHTML =`, `document.write(`
  - Django / Jinja2: `|safe`, `mark_safe(`
- If rich HTML rendering is required (e.g. Markdown preview), sanitize with `DOMPurify` (frontend) or `bleach` / `nh3` (Python backend).
- Validate user-supplied redirect or link URLs to block `javascript:` and `data:` schemes (allow only `http://`, `https://` or relative `/...` paths).

### 4. CSRF & Open Redirects
- Ensure cookie-authenticated state-changing forms and endpoints enforce CSRF tokens (never disable `@csrf_exempt` globally on session-authenticated routes).
- Validate `next=` / `redirect=` query parameters against relative paths or an explicit domain allowlist.
