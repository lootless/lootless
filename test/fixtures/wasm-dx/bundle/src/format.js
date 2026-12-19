export function shout(text) {
  if (typeof text !== 'string') throw new TypeError('shout: text must be a string');
  return text.toUpperCase() + '!';
}
