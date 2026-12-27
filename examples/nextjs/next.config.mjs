export default {
  output: 'standalone', // .next/standalone: a server that needs no config file, and holds only the modules it uses
  outputFileTracingRoot: import.meta.dirname, // this folder is the whole project, whatever lockfiles are above it
  // no image optimizer: it decodes images with native code in this process. Its other ways, a worker or a process, are
  // refused by lootless-start too, and a request for an image can then hold the server up
  images: { unoptimized: true },
  turbopack: { root: import.meta.dirname },
};
