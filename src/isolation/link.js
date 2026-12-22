// The sandbox's end of the pipe to its parent (child.js), as process.send and process.on('message'). First import of
// every sandbox runtime. When the parent goes away the pipe closes, and the sandbox with it: no orphan remains (on
// Windows, ending the parent does not end its children).
import net from 'node:net';
import { leaveNetwork } from './seal.js';
import { onFrames, writeFrame } from './frames.js';

const pipe = new net.Socket({ fd: 3, readable: true, writable: true });
leaveNetwork();
// taken before the seal: process.exit() ends in it, and an error thrown there is one a handler's code can catch
const exit = process.reallyExit.bind(process);
pipe.on('error', () => {});
pipe.on('close', () => exit(0));
pipe.on('end', () => exit(0));
onFrames(pipe, (m) => process.emit('message', m));

/** written: called when the message, and all before it, have left this process. */
process.send = (m, written) => writeFrame(pipe, m, undefined, written);
