// Messages between the app, the sandbox host, and sandboxes: a 4-byte length, then JSON.
//
// Not Node's own channel (child_process's 'ipc'): that one takes messages of its own from the other side
// ({ cmd: 'NODE_HANDLE_ACK' }), throws in the parent on a line that is not JSON, and collects a line without an end
// until the memory is gone. A sandbox is the other side, so one that was taken over could end the app with one line.
// Here a length is checked before anything is collected, and whatever is wrong ends the connection, nothing else.

/** The longest message: checked by the one who sends it (an error there) and by the one who reads it (the end of the connection). */
export const MAX_FRAME = 16 * 2 ** 20;
const PROGRESS = 64 * 1024;
/** What a message forwarded by the sandbox host may add to it. */
export const ENVELOPE = 64 * 1024;
/** Written but not read by the other side: past this, it is not reading. */
const MAX_UNREAD = 64 * 2 ** 20;

/** written: called when the message has left this process. */
export function writeFrame(socket, obj, max = MAX_FRAME, written = undefined) {
  if (socket.destroyed || !socket.writable) return false;
  const body = Buffer.from(JSON.stringify(obj) ?? 'null');
  if (body.length > max) throw Object.assign(new Error(`message too large (${body.length} bytes)`), { code: 'ERR_LOOTLESS_FRAME' });
  const head = Buffer.allocUnsafe(4);
  head.writeUInt32BE(body.length);
  socket.write(Buffer.concat([head, body]), written);
  if (socket.writableLength > MAX_UNREAD) socket.destroy(new Error('the other side does not read'));
  return true;
}

/**
 * Calls handler with each message, and its length. A frame that is too long or not JSON, or a handler that throws, destroys the socket.
 * For the side that reads a sandbox:
 * within: ms in which a frame that began must go on by PROGRESS bytes or be complete (a few bytes of one, written to
 *   the pipe by a cell, would take the messages of every other cell for its content). A long frame takes a while when
 *   this thread is busy: little is read in each turn of the loop.
 * total: ms in which it must be complete, however much comes.
 * Returns { unfinished }: whether a frame is only partly there.
 * share: the part of this thread's time (0 to 1) this side's messages may take. Past it, they wait.
 */
export function onFrames(socket, handler, { max = MAX_FRAME, within = 0, total = within, share = 1 } = {}) {
  const head = Buffer.allocUnsafe(4);
  let have = 0; // bytes of the head, or of the body once there is one
  let need = -1; // the body's length, once the head is read
  let body = null; // one buffer that grows with what has come: a body sent byte by byte is not a list of pieces
  let frame = 0;
  let timer = null;
  let spent = 0; // ms, since `from`
  let from = 0;

  const began = () => {
    frame++;
    if (!within) return;
    const mine = frame;
    const started = performance.now();
    const wait = (from) => {
      const enough = () => have >= from + PROGRESS && performance.now() - started < total;
      const open = () => frame === mine && (have > 0 || need !== -1) && !socket.destroyed;
      timer = setTimeout(() => {
        if (!open()) return;
        if (enough()) return wait(have);
        // this thread may have been busy: what has come meanwhile is read first
        timer = setTimeout(() => {
          if (!open()) return;
          if (enough()) wait(have);
          else socket.destroy(new Error('unfinished frame'));
        }, 200).unref();
      }, within).unref();
    };
    wait(0);
  };
  const read = (chunk) => {
    let at = 0;
    while (at < chunk.length && !socket.destroyed) {
      if (need === -1) {
        if (have === 0) began();
        const n = Math.min(4 - have, chunk.length - at);
        chunk.copy(head, have, at, at + n);
        have += n;
        at += n;
        if (have < 4) return;
        need = head.readUInt32BE(0);
        have = 0;
        if (need > max) {
          socket.destroy(new Error('frame too large'));
          return;
        }
      }
      let part;
      if (have === 0 && chunk.length - at >= need) part = chunk.subarray(at, (at += need));
      else {
        const n = Math.min(need - have, chunk.length - at);
        if (body === null || body.length < have + n) {
          const larger = Buffer.allocUnsafeSlow(Math.min(need, Math.max(have + n, 2 * (body?.length ?? 0), 64 * 1024)));
          body?.copy(larger, 0, 0, have);
          body = larger;
        }
        chunk.copy(body, have, at, at + n);
        have += n;
        at += n;
        if (have < need) return;
        part = body.subarray(0, need);
      }
      clearTimeout(timer);
      have = 0;
      need = -1;
      body = null;
      try {
        handler(JSON.parse(part.toString('utf8')), part.length);
      } catch (e) {
        socket.destroy(e instanceof SyntaxError ? new Error('malformed frame') : e);
        return;
      }
    }
  };
  socket.on('close', () => clearTimeout(timer));
  socket.on('data', (chunk) => {
    if (share >= 1) return read(chunk);
    const start = performance.now();
    if (start - from > 100) {
      from = start;
      spent = 0;
    }
    read(chunk);
    spent += performance.now() - start;
    if (spent < 25 || socket.destroyed) return;
    socket.pause();
    setTimeout(() => socket.resume(), spent / share - spent);
    spent = 0;
  });
  return { get unfinished() { return have > 0 || need !== -1; } };
}
