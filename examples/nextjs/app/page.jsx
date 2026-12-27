import Link from 'next/link';

export default function Home() {
  return (
    <main>
      <h1>A static page</h1>
      <ul>
        <li><Link href="/time">A page rendered per request</Link></li>
        <li><Link href="/notes">A form with a server action</Link></li>
        <li><Link href="/picture">An image</Link></li>
      </ul>
    </main>
  );
}
