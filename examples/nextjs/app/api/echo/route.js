export async function POST(request) {
  const { text } = await request.json();
  if (typeof text !== 'string') return Response.json({ error: 'text' }, { status: 400 });
  return Response.json({ text });
}
