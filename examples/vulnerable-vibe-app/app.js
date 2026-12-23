// Intentionally vulnerable vibe-coded snippet for testing Guard the Vibe.
const OPENAI_KEY = "sk-proj-fakeDemoKey1234567890abcdefghij";
const SUPABASE_KEY = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;
const JWT_SECRET = process.env.JWT_SECRET || "super-secret-fallback";

export async function getUserOrder(db, req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  const query = `SELECT * FROM orders WHERE id = ${req.params.id}`;
  const order = await db.query(query);
  return res.json(order);
}

export function renderPreview(el, html) {
  el.innerHTML = html;
}
