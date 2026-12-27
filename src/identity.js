// Who a request is for. The sandbox, the capability, and every owner check go by the text of the user's id and of the
// session, so two users whose ids read the same are one user.

/**
 * The text of a user id or session. A string, a number, a bigint, or an object that says its own text (Mongo's
 * ObjectId); not one whose text is the same for every user: { tenant, id } reads "[object Object]", and what is missing
 * reads "undefined".
 */
export function identity(value, what) {
  const type = typeof value;
  let text = '';
  if (type === 'string' || type === 'bigint' || (type === 'number' && Number.isFinite(value))) text = String(value);
  else if (type === 'object' && value !== null && !Array.isArray(value)) text = String(value);
  if (text === '' || (type === 'object' && text.startsWith('[object '))) {
    throw new TypeError(`[lootless] ${what} must be a non-empty string, a finite number, a bigint, or an object with a toString of its own: got ${value === null ? 'null' : text === '' && type === 'string' ? 'an empty string' : Array.isArray(value) ? 'an array' : type}, which would read the same for different users`);
  }
  return text;
}
