// Work done for a response must end when its client leaves. The response's own 'close' event does not say so for a
// pipelined response still queued behind another on the connection: Node closes only the one being written. So the
// socket is watched, with one listener per socket however many requests it carries.
const watched = new WeakMap(); // socket → the functions to call

/** Call fn when this socket closes (now, if it has). Returns a function that stops watching. */
export function onSocketClose(socket, fn) {
  if (socket.destroyed) {
    fn();
    return () => {};
  }
  let set = watched.get(socket);
  if (!set) {
    set = new Set();
    watched.set(socket, set);
    socket.once('close', () => {
      for (const f of [...set]) f();
      set.clear();
    });
  }
  set.add(fn);
  return () => set.delete(fn);
}
