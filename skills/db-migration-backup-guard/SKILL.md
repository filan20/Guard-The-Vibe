---
name: db-migration-backup-guard
description: Protect databases against destructive startup migrations (sequelize.sync force, prisma --force-reset, drop_all, migrate:fresh), publicly exposed SQL dumps or SQLite files and unbounded query DoS.
---

# Database Migration, Backup & Availability Guard

AI assistants debugging schema drift frequently insert destructive reset flags into startup scripts or leave local SQLite files and `.sql` backups inside `public/`—causing catastrophic production data wipes or full database leaks.

## When to Activate
- Any codebase using Prisma, Drizzle, Sequelize, TypeORM, SQLAlchemy, Django, Laravel, SQLite, or database backup/seed scripts.

## Mandatory Checks

### 1. Ban Destructive Schema Reset Flags in Code & Boot Scripts
Never leave destructive wipe commands in application boot hooks, Docker entrypoints, or CI scripts:
- **Vulnerable:** `await sequelize.sync({ force: true })`, `prisma db push --force-reset`, `Base.metadata.drop_all(engine)`, `php artisan migrate:fresh`
- **Secure:** Use versioned forward-only migrations (`prisma migrate deploy`, `alembic upgrade head`, `php artisan migrate --force`) in dedicated release steps.

### 2. Zero Database Files or SQL Dumps in Public Webroots
- Verify no `.sqlite`, `.sqlite3`, `.db`, `.sql`, `.dump`, or `.bak` files reside inside `public/`, `static/`, `dist/`, or Git history.
- Ensure backup scripts encrypt dumps at rest, store them in private buckets, and never log DB passwords on the CLI (`PGPASSWORD` env or `.pgpass` instead of inline flags).

### 3. Connection Pooling, Statement Timeouts & Query DoS Guards
- Configure explicit database `statement_timeout` (e.g. `5–15s`) and connection pool caps so slow queries or burst traffic cannot exhaust DB connections.
- Guard public search endpoints against unbounded `LIKE '%term%'` full-table scans (enforce minimum query length, indexes/FTS, and strict result limits).

## Mapped Scanner Rules
- `GTV-038` (`CRITICAL`): Destructive schema reset flag in code or scripts (`sync({ force: true })`, `--force-reset`, `metadata.drop_all`, `migrate:fresh`)

## Verification Checklist
- [ ] Zero destructive reset commands exist in app startup, Dockerfiles, or deploy scripts
- [ ] No SQLite files or `.sql` backups exist in `public/`/`static/` or tracked in Git
- [ ] Production database connections enforce pooling limits and query statement timeouts
