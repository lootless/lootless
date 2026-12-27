import { headers } from 'next/headers';

export default async function Time() {
  await headers(); // makes the page dynamic
  return <p>Rendered at <time>{new Date().toISOString()}</time></p>;
}
