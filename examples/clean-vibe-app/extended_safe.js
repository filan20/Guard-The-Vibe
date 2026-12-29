// Clean outbound webhook, GraphQL, cache, and Electron config (0 findings).
export const graphqlConfig = {
  introspection: process.env.NODE_ENV !== "production",
};

export const electronWindow = {
  webPreferences: {
    nodeIntegration: false,
    contextIsolation: true,
    sandbox: true,
    webSecurity: true,
  },
};

export async function getPrivateProfile(req, res, db) {
  res.setHeader("Cache-Control", "private, no-store");
  return res.json(await db.users.findUnique({ where: { id: req.user.id }, select: { id: true, name: true } }));
}

export async function deliverSafeWebhook(webhook, event) {
  await fetch(webhook.url, {
    method: "POST",
    body: JSON.stringify(event),
    signal: AbortSignal.timeout(5000),
  });
}
