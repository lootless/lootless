// Who a request is for. The sandbox, the capability, and every owner check go by the text of the user's id and of the
// session, so two users whose ids read the same are one user.

/**
 * The text of a user id or session. A string, a number, a bigint, or an object that says its own text (Mongo's
 * ObjectId); not one whose text is the same for every user: { tenant, id } reads "[object Object]", and what is missing
 * reads "undefined". Bytes are not text either: those that are no UTF-8 all read alike.
 */
export function identity(value, what) {
  const type = typeof value;
  let text = '';
  if (type === 'string' || type === 'bigint' || (type === 'number' && Number.isFinite(value))) text = String(value);
  else if (type === 'object' && value !== null && !Array.isArray(value) && !ArrayBuffer.isView(value)) text = String(value);
  if (text === '' || (type === 'object' && text.startsWith('[object '))) {
    throw new TypeError(`[lootless] ${what} must be a non-empty string, a finite number, a bigint, or an object with a toString of its own (not bytes: pass their hex text): got ${value === null ? 'null' : text === '' && type === 'string' ? 'an empty string' : Array.isArray(value) ? 'an array' : type}, which would read the same for different users`);
  }
  return text;
}

/**
 * The id as a sandbox is given it (ctx.user.id): the text the owner checks go by, or a number as it is. On its way there
 * an object would become what its fields say, and a bigint would not arrive.
 */
export function sandboxUser(user) {
  const text = identity(user?.id, 'the user id');
  return { id: typeof user.id === 'number' ? user.id : text };
}
