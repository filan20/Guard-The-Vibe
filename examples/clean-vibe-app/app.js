// Clean reference app that must produce 0 findings in quick_scan.py.
// Commented env example NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY should be ignored.
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN;

export async function getUserOrder(db, req, res) {
  res.setHeader("Access-Control-Allow-Origin", ALLOWED_ORIGIN);
  const order = await db.query(
    "SELECT id, status FROM orders WHERE id = $1 AND user_id = $2",
    [req.params.id, req.session.userId],
  );
  return res.json({ order });
}

export function attachSafePopupListener() {
  window.addEventListener("message", (event) => {
    if (event.origin !== ALLOWED_ORIGIN) return;
    console.info("Received verified message");
  });
}

export function renderTrustedMarkup(el, sanitizedHtml) {
  el.innerHTML = sanitizedHtml; // gtv-ignore: GTV-009
}
