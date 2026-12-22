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

/**
 * End connections whose client stopped reading what was sent to it. Node ends idle connections and slow requests, but a
 * response that is never read kept its connection, and the file or upstream behind it, for good.
 * The socket's timer starts again with every read and write, and Node starts it again itself while a long write moves.
 * A client can send something now and then and still read nothing, so what is left to send is looked at by itself.
 * unread: how long that may stand still. Longer than ms: Linux says that a socket takes more only once about a third of
 * its send buffer is free (up to 1.3 MB), so a client that reads slowly shows no progress for a while. At 5 minutes, one
 * that reads 5 KB/s is left alone.
 */
export function endStalled(server, ms = 60_000, unread = ms * 5) {
  const busy = new WeakMap(); // socket → responses being made
  server.on('request', (req, res) => {
    const { socket } = req;
    busy.set(socket, (busy.get(socket) ?? 0) + 1);
    res.once('close', () => busy.set(socket, busy.get(socket) - 1));
  });
  // Node's keep-alive timer comes here too: nothing being made and nothing left to send is an idle connection.
  // A handler that is still working is left alone, and a response that is not read is look()'s.
  server.setTimeout(ms, (socket) => {
    if (!socket.writableLength && !busy.get(socket)) socket.destroy();
  });
  const seen = new Map(); // socket with something left to send → { how far it was sent, since when }
  const sockets = new Set();
  let timer = null;
  const look = () => {
    const now = Date.now();
    for (const socket of sockets) {
      if (!socket.writableLength) {
        seen.delete(socket);
        continue;
      }
      const sent = `${socket.bytesWritten - socket.writableLength} ${socket._handle?.writeQueueSize}`;
      const last = seen.get(socket);
      if (last?.sent !== sent) seen.set(socket, { sent, since: now });
      else if (now - last.since >= unread) socket.destroy();
    }
  };
  server.on('connection', (socket) => {
    sockets.add(socket);
    timer ??= setInterval(look, unread / 10).unref();
    socket.once('close', () => {
      sockets.delete(socket);
      seen.delete(socket);
      if (sockets.size) return;
      clearInterval(timer);
      timer = null;
    });
  });
}
