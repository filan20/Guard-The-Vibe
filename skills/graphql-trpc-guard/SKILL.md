---
name: graphql-trpc-guard
description: Harden GraphQL and tRPC APIs against production introspection exposure, alias/batching rate-limit bypass, nested field authorization leaks and unguarded tRPC publicProcedure mutations.
---

# GraphQL & tRPC Security Guard

Schema-driven APIs let vibe-coded apps move fast, but AI assistants frequently leave GraphQL introspection enabled in production, overlook batching/alias amplification, expose private fields through nested resolvers, or leave tRPC mutations on `publicProcedure`.

## When to Activate
- Repositories using Apollo Server, GraphQL Yoga, Pothos, Hasura, Strawberry/Graphene, or `@trpc/server`.

## Mandatory Checks

### 1. Disable Production Introspection & Playgrounds
Never hardcode `introspection: true`, `graphiql: true`, or `playground: true` in production:
- **Vulnerable:** `new ApolloServer({ typeDefs, resolvers, introspection: true })`
- **Secure:** `introspection: process.env.NODE_ENV !== "production"` and disable interactive playgrounds in production builds.

### 2. Batching, Alias & Depth Amplification Limits
- Cap query depth (e.g. max depth `6–8`), query complexity/cost, and maximum aliases/batched operations per HTTP request so attackers cannot stuff 100 `login` mutations into a single POST to bypass HTTP rate limits.

### 3. Nested Resolver & Field-Level Authorization
- Re-verify authorization on sensitive nested fields (e.g. `User.email`, `User.billing`, `Order.owner`) instead of checking auth only on the root query.
- Avoid exposing raw ORM models as GraphQL object types without field allowlists.

### 4. tRPC Procedure Boundaries & Input Schemas
- Audit every `.mutation(...)` and private `.query(...)` to ensure it uses `protectedProcedure` (or role-checked `adminProcedure`), never `publicProcedure` accidentally.
- Require strict `.input(z.object(...))` schemas on every procedure and enforce ownership (`ctx.session.user.id`) inside the handler.

## Mapped Scanner Rules
- `GTV-034` (`HIGH`): GraphQL `introspection: true`, `graphiql: true`, or `playground: true` hardcoded enabled

## Verification Checklist
- [ ] Introspection and GraphiQL/Playground are disabled when `NODE_ENV=production`
- [ ] Query depth, complexity, and batching/alias limits are enforced
- [ ] Every private GraphQL field resolver and tRPC mutation enforces server-side auth and schema validation
