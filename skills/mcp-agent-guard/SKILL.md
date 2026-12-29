---
name: mcp-agent-guard
description: Secure MCP servers, agentic tool sandboxes and multi-tenant RAG vector databases against unauthenticated bindings, DNS rebinding, tool poisoning, over-broad permissions and cross-tenant data leakage.
---

# MCP & Agentic Infrastructure Guard

Vibe-coded apps increasingly ship custom MCP (Model Context Protocol) servers, tool-calling agents, and RAG vector stores. Misconfigured MCP transports or unscoped vector queries can expose local filesystems, internal APIs, or other tenants' private documents.

## When to Activate
- Repositories containing `mcp.json`, `.mcp.json`, `@modelcontextprotocol/*`, `fastmcp`, custom MCP server handlers, or vector databases (`pgvector`, Pinecone, Qdrant, Chroma, Weaviate).

## Mandatory Checks

### 1. MCP Transport Binding, Auth & DNS Rebinding
- Local HTTP/SSE MCP servers must bind strictly to loopback (`127.0.0.1`), never `0.0.0.0` without authentication:
  - **Vulnerable:** `mcp = FastMCP("tools", host="0.0.0.0")`
  - **Secure:** Bind to `127.0.0.1` for local use, or enforce OAuth 2.1 / signed Bearer token authentication AND strict `Host` + `Origin` header validation for remote servers (prevents DNS rebinding attacks).

### 2. Least-Privilege Tool & Filesystem Sandboxing
- Never mount root `/` or broad home directories into filesystem MCP servers (`["@modelcontextprotocol/server-filesystem", "/"]`). Restrict paths to a single explicit workspace directory.
- Split read-only tools from mutating/destructive tools and enforce database read-only roles for analytical SQL tools.

### 3. Tool Poisoning & Untrusted Server Pinning
- Review third-party MCP tool descriptions for hidden prompt-injection instructions targeting the host agent (*tool poisoning* / *rug-pull updates*).
- Pin third-party MCP packages by exact version/commit instead of unpinned `npx -y ...@latest`.

### 4. Multi-Tenant RAG & Vector DB Isolation
- Every vector similarity query MUST enforce an authenticated `tenant_id` or `user_id` metadata filter at the database layer before returning chunks to the LLM:
  - **Vulnerable:** `SELECT content FROM embeddings ORDER BY vec <-> $1 LIMIT 5;`
  - **Secure:** `SELECT content FROM embeddings WHERE tenant_id = $2 ORDER BY vec <-> $1 LIMIT 5;`
- Never pass master/admin OAuth tokens through to downstream MCP tools; mint narrowly scoped tokens per user session.

## Mapped Scanner Rules
- `GTV-027` (`CRITICAL`): MCP server exposed on `0.0.0.0` or configured with unrestricted root `/` filesystem access

## Verification Checklist
- [ ] Remote MCP endpoints require authentication plus `Host`/`Origin` validation; local servers bind to `127.0.0.1`
- [ ] Filesystem, shell, and DB MCP tools follow strict directory/role least-privilege
- [ ] All vector/RAG queries filter by authenticated `tenant_id`/`user_id` before context assembly
