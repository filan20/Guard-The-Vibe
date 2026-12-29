---
name: upload-file-guard
description: Harden file upload endpoints and object storage buckets against path traversal, MIME spoofing, SVG stored XSS, zip slip, EXIF PII leaks and public bucket exposure.
---

# Upload & File Storage Guard

Unrestricted file uploads are one of the fastest paths from a simple vibe-coded app to Stored XSS, filesystem overwrite, or private document leaks.

## When to Activate
- Any endpoint handling multipart file uploads (`multer`, `formidable`, FastAPI `UploadFile`, Django `FileField`, Laravel `Storage`) or presigned S3/R2/GCS/Supabase Storage uploads.

## Mandatory Checks

### 1. Path Traversal Prevention
- Never join user-supplied filenames directly onto disk paths:
  - **Vulnerable:** `const dest = path.join(UPLOAD_DIR, req.file.originalname);`
  - **Secure:** Generate a random UUID filename with an allowlisted extension and verify `path.resolve(dest).startsWith(path.resolve(UPLOAD_DIR) + path.sep)`.

### 2. Strict File Type, Magic-Byte & Size Validation
- Enforce a strict byte-size limit before buffering to disk/memory (e.g. `5 MB` for avatars/receipts).
- Use an explicit extension **allowlist** (e.g. `.png`, `.jpg`, `.webp`, `.pdf`), never a blocklist.
- Inspect magic bytes (file header signature) instead of trusting the client `Content-Type` header alone.
- For archive uploads (`.zip`/`.tar`), block **Zip Slip** (`../` entries) and cap uncompressed output size to stop decompression bombs.

### 3. Stored XSS & EXIF Privacy
- **Reject `.svg` and `.html` uploads** unless strictly sanitized and served from a separate sandboxed origin, because SVGs execute embedded `<script>` tags.
- Serve user uploads with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.
- Re-encode or strip EXIF metadata (GPS coordinates, device info) from user-uploaded photos before public display.

### 4. Private Storage Buckets & Presigned URLs
- Store private documents (invoices, IDs, contracts) in **private** buckets and serve them via short-lived **signed URLs** only after verifying ownership.
- Restrict presigned `PUT` URLs by exact content-type, content-length range, and unique server-generated object key.

## Mapped Scanner Rules
- `GTV-028` (`CRITICAL`): Unsafe upload filename path join (traversal) or dangerous `.svg`/`.html` allowlist

## Verification Checklist
- [ ] Filenames are server-generated UUIDs verified to stay inside the upload directory
- [ ] Size limits, extension allowlists, and magic-byte validation are enforced server-side
- [ ] Private user files reside in private buckets served via short-lived signed URLs after ownership checks
