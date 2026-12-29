---
name: injection-xss-guard
description: Detect and fix SQL/NoSQL injection, ORM raw query escapes, OS command injection, SSTI, prototype pollution, unsafe eval, XSS, CSRF and open redirects.
---

# Injection & XSS Guard

When AI assistants debug failing queries or render rich UI quickly, they routinely introduce string interpolation into SQL, ORM raw calls, shell commands, template engines, or DOM sinks.

## When to Activate
- Always active during `vibe-security-audit`.
- Any codebase building SQL/NoSQL queries, invoking OS commands, rendering HTML/Markdown, or handling redirect parameters.

## Mandatory Checks

### 1. SQL, ORM Raw Escape & NoSQL Injection
- Flag raw SQL constructed via concatenation, template literals (single or multi-line), Python f-strings, or raw ORM escapes (`prisma.$queryRawUnsafe`, `knex.raw`, `sequelize.literal`, Django `.extra()`):
  - **Vulnerable:** ``db.query(`SELECT * FROM orders WHERE id = ${req.params.id}`)``
  - **Secure:** `db.query("SELECT * FROM orders WHERE id = $1", [req.params.id])`
- For MongoDB/Mongoose, validate request payloads with strict schemas (`zod`/`pydantic`) so untrusted objects (`{ "$ne": null }`) cannot inject query operators.

### 2. Command Injection, Dynamic Eval & SSTI
- Flag `eval(`, `new Function(`, `exec(`, `os.system(`, `subprocess.*(..., shell=True)`, and `child_process.exec(` receiving dynamic input.
- Replace with `execFile` / `subprocess.run([...], shell=False)` using argument arrays and allowlisted values.
- Never pass user-controlled strings as template source into Jinja2 (`Template(user_input)`), EJS, or Handlebars (Server-Side Template Injection).

### 3. Cross-Site Scripting (XSS) & Prototype Pollution
- Audit every raw HTML sink: `dangerouslySetInnerHTML`, `v-html`, `.innerHTML =`, `document.write(`, Django/Jinja2 `|safe` and `mark_safe(`.
- When rich HTML is required, sanitize strictly with `DOMPurify.sanitize(html)` (frontend) or `nh3`/`bleach` (Python).
- Block `javascript:` and `data:` schemes in user-supplied `href`/`src` attributes.
- Avoid recursive merges (`_.merge`, custom deep merge) of untrusted JSON onto plain objects without blocking `__proto__`, `constructor`, and `prototype`.

### 4. CSRF & Open Redirects
- Keep CSRF protection enabled on cookie-authenticated state-changing routes (avoid broad `@csrf_exempt`).
- Validate `next=` / `redirect=` query parameters against relative paths starting with a single `/` (blocking `//evil.com`) or an explicit host allowlist.

## Mapped Scanner Rules
- `GTV-006` (`CRITICAL`): SQL injection via f-string, template literal (single/multi-line), or string concatenation
- `GTV-007` (`CRITICAL`): OS shell execution (`shell=True`, `os.system`, `child_process.exec`)
- `GTV-008` (`HIGH`): Dynamic code execution (`eval`, `new Function`)
- `GTV-009` (`HIGH`): Unsafe raw HTML sink (`dangerouslySetInnerHTML`, `v-html`, `.innerHTML`, `mark_safe`, `|safe`)

## Verification Checklist
- [ ] All SQL queries use bound parameters or safe ORM builders
- [ ] Zero dynamic `eval`, `shell=True`, or unsanitized raw HTML sinks remain
- [ ] Redirect targets and user-supplied URLs reject external/non-HTTP(S) schemes
