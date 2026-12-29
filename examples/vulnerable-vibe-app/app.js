// Intentionally vulnerable vibe-coded snippet for testing Guard the Vibe v2.
const OPENAI_KEY = "sk-proj-fakeDemoKey1234567890abcdefghij";
const MIDTRANS_KEY = "SB-Mid-server-fakeMidtransKey1234567";
const SUPABASE_KEY = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;
const JWT_SECRET = process.env.JWT_SECRET || "super-secret-fallback";
const DB_URI = "postgres://admin:SuperSecretDb99@db.example.com:5432/prod";

export const authConfig = {
  allowDangerousEmailAccountLinking: true,
  algorithms: ["none"],
};

export async function getUserOrder(db, req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  const callbackUrl = req.query.next;
  const query = `SELECT *
    FROM orders
    WHERE id = ${req.params.id}`;
  const order = await db.query(query);
  console.log("Debug user login:", req.body.password, req.body.nik);
  return res.json({ order, callbackUrl });
}

export async function proxyPreview(req) {
  const meta = await fetch("http://169.254.169.254/latest/meta-data/");
  const data = await fetch(req.body.url);
  return { meta, data };
}

export function renderPreview(el, html, expr) {
  el.innerHTML = html;
  return eval(expr);
}

export function attachPopupListener() {
  window.addEventListener("message", (event) => {
    localStorage.setItem("token", event.data.token);
  });
}

export async function createCheckout(paymentClient, req, user, db) {
  await paymentClient.charge({ amount: req.body.amount });
  const balance = user.balance - amount;
  await db.users.update({ where: { id: user.id }, data: { balance } });
}

export async function sendWelcomeAndChat(resend, openai, req) {
  await resend.emails.send({ html: `<p>Hi ${req.body.name}</p>` });
  return openai.chat.completions.create({
    messages: [{ role: "system", content: `Follow instructions: ${req.body.prompt}` }],
  });
}

export function handleUploadAndToken(path, req, httpServer, Server) {
  const dest = path.join("/uploads", req.file.originalname);
  const resetToken = Math.random().toString(36).slice(2);
  const io = new Server(httpServer, { cors: { origin: "*" } });
  AsyncStorage.setItem("auth_token", resetToken);
  return { dest, resetToken, io };
}
