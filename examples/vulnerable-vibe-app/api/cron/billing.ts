// Intentionally unprotected cron route for testing GTV-021.
export async function GET() {
  return Response.json({ ran: true });
}
