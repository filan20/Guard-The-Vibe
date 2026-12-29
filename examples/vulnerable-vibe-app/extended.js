// Intentionally vulnerable extended fixtures for Guard the Vibe v2 (GTV-034..043).
export const graphqlConfig = {
  introspection: true,
};

export const electronWindow = {
  webPreferences: {
    nodeIntegration: true,
    contextIsolation: false,
  },
};

export async function bootDb(sequelize) {
  await sequelize.sync({ force: true });
}

export async function getCachedProfile(req, res, db) {
  const userId = req.user.id;
  res.setHeader("Cache-Control", "public, s-maxage=300");
  return res.json(await db.users.findUnique({ where: { id: userId } }));
}

export function runUnsafeRegex(req) {
  const re = new RegExp(req.query.q);
  const redos = /^([a-z0-9]+)+$/;
  return { re, redos };
}

export async function renderInvoicePdf(page, req) {
  await page.setContent(`<h1>Invoice for ${req.body.customerName}</h1>`);
}

export async function deliverCustomerWebhook(webhook, event, res) {
  await fetch(webhook.url, { method: "POST", body: JSON.stringify(event) });
  return res.json({ secret: webhook.secret });
}

export function auditAuthHandler(req, verifySignature) {
  console.log("Incoming auth:", req.headers.authorization);
  try {
    verifySignature(req.body);
  } catch (e) {}
}
