---
name: pdf-export-guard
description: Secure PDF, CSV, Excel and headless-browser export features against CSV/Excel formula injection (DDE), server-side XSS to local file read (file://), and Puppeteer/Playwright/WeasyPrint SSRF.
---

# PDF, CSV & Document Export Guard

Almost every vibe-coded SaaS dashboard includes "Export to CSV / Excel / PDF Invoice." Unsanitized cells allow Excel formula execution on admin machines, and unsanitized HTML inside Puppeteer/Playwright/WeasyPrint PDF generators leads directly to SSRF and local file read.

## When to Activate
- Repositories generating PDFs (`puppeteer`, `playwright`, `weasyprint`, `wkhtmltopdf`, `html-pdf`, `dompdf`) or exporting CSV/Excel spreadsheets (`csv-stringify`, `papaparse`, `xlsx`, `openpyxl`, `pandas.to_csv`).

## Mandatory Checks

### 1. Prevent CSV & Excel Formula Injection (DDE)
When exporting user-controlled fields (names, notes, addresses) into CSV or `.xlsx`, neutralize any cell starting with `=`, `+`, `-`, `@`, `\t`, or `\r`:
- **Vulnerable:** `rows.map(r => `${r.name},${r.notes}`).join("\n")`
- **Secure:** Prefix cells matching `/^[=+\-@\t\r]/` with a leading single quote (`'`) and escape double quotes properly via a CSV library.

### 2. Prevent Server-Side XSS, Local File Read & SSRF in PDF Renderers
HTML-to-PDF renderers execute JavaScript and fetch external resources on your server:
- **Vulnerable:** ``await page.setContent(`<h1>Invoice for ${req.body.customerName}</h1>`);``
- **Secure:** Escape/sanitize all dynamic values before HTML rendering, intercept network requests in Puppeteer/Playwright to **block `file://` and private/metadata IPs (`127.0.0.0/8`, `169.254.169.254`)**, and disable JavaScript (`page.setJavaScriptEnabled(false)`) when rendering static invoices.
- Never pass raw user URLs into `page.goto(req.query.url)` without full SSRF validation.

### 3. Sandbox & Resource Caps for Headless Browsers
- Avoid `--no-sandbox` when rendering untrusted content; always close browser pages in `finally` blocks and enforce strict render timeouts (e.g. `10s`) plus concurrency limits.

## Mapped Scanner Rules
- `GTV-041` (`HIGH`): Untrusted request HTML or URL passed directly into Puppeteer/Playwright `page.setContent`/`page.goto` or WeasyPrint `HTML(string=f"...")`

## Verification Checklist
- [ ] CSV/Excel exports neutralize leading formula characters (`=`, `+`, `-`, `@`, `\t`, `\r`)
- [ ] HTML-to-PDF generators escape all user data, block `file://`/private IPs, and disable unnecessary JS
- [ ] Headless browser instances enforce strict timeouts, concurrency caps, and guaranteed cleanup
