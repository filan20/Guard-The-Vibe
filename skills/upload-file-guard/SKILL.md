---
name: upload-file-guard
description: Harden file upload endpoints and object storage buckets against path traversal, MIME spoofing, SVG stored XSS and public bucket data leaks.
---

# Upload & File Storage Guard

Unrestricted file uploads are one of the fastest paths from a simple vibe-coded app to Stored XSS or Remote Code Execution.

## Mandatory Checks

### 1. Path Traversal Prevention
- Never join user-supplied filenames directly onto disk paths (`path.join(UPLOAD_DIR, file.originalname)`).
- Generate a random server-side filename (UUID + allowlisted extension) and verify the resolved path remains inside the upload root directory.

### 2. File Type & Size Validation
- Enforce a strict maximum file size before buffering to disk/memory (e.g. `5 MB` for avatars/receipts).
- Validate allowed extensions using an explicit **allowlist** (e.g. `.png`, `.jpg`, `.webp`, `.pdf`), never a blocklist.
- Inspect magic bytes (file header signature) rather than trusting `Content-Type` headers alone.

### 3. Prevent Stored XSS via Uploaded Files
- **Avoid allowing `.svg` or `.html` uploads** unless strictly sanitized, because SVGs can contain `<script>` tags that execute under your domain origin.
- Serve user-uploaded files with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`, or from a separate sandboxed storage domain.

### 4. Cloud Storage Bucket Privacy
- Keep private user documents (invoices, IDs, contracts) in **private** S3 / GCS / Supabase Storage buckets and serve them exclusively via short-lived **signed URLs** after verifying ownership.
