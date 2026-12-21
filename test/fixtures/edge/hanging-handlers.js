// a module that never finishes loading
setInterval(() => {}, 1000);
await new Promise(() => {});
export default { any: () => 1 };
