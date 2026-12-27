import Image from 'next/image';

export default function Picture() {
  return <Image src="/square.png" alt="A square" width={64} height={64} />;
}
