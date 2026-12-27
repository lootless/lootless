import { redirect } from 'next/navigation';

async function add(form) {
  'use server';
  // what arrives here is input like any other: check it
  const text = form.get('text');
  if (typeof text !== 'string' || text.length === 0 || text.length > 200) redirect('/notes?error=1');
  redirect(`/notes?added=${text.length}`);
}

export default async function Notes({ searchParams }) {
  const { added } = await searchParams;
  return (
    <form action={add}>
      {typeof added === 'string' && <p>Added {added} characters</p>}
      <input name="text" aria-label="Note" />
      <button>Add</button>
    </form>
  );
}
