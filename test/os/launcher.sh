#!/bin/sh
# Runs in the image: what the launcher (deploy/sandbox/nosocket.c) refuses and what still works, by signals sent from a
# process started through it to another process of the same user. Exits 1 at the first difference.
sleep 60 &
other=$!
run() { /usr/local/bin/lootless-nosocket /usr/local/bin/node -e "$1"; }
[ "$(run "try { process.kill($other, 'SIGKILL'); console.log('sent') } catch (e) { console.log(e.code) }")" = EPERM ] || { echo 'kill of another process: not refused'; exit 1; }
[ "$(run "try { process.kill($other, 0); console.log('sent') } catch (e) { console.log(e.code) }")" = EPERM ] || { echo 'signal 0 to another process: not refused'; exit 1; }
[ "$(run "try { process.kill(-1, 'SIGKILL'); console.log('sent') } catch (e) { console.log(e.code) }")" = EPERM ] || { echo 'kill of every process: not refused'; exit 1; }
[ "$(run "try { require('os').setPriority($other, 5); console.log('set') } catch (e) { console.log(e.info.code) }")" = EPERM ] || { echo 'priority of another process: not refused'; exit 1; }
kill -0 $other || { echo 'the other process ended'; exit 1; }
[ "$(run "process.on('SIGUSR2', () => { console.log('self'); process.exit(0) }); process.kill(process.pid, 'SIGUSR2'); setTimeout(() => {}, 5000)")" = self ] || { echo 'a signal to itself: refused'; exit 1; }
run "process.kill(process.pid, 'SIGKILL')"; [ $? = 137 ] || { echo 'SIGKILL to itself'; exit 1; }
run "process.abort()" 2>/dev/null; [ $? = 134 ] || { echo 'abort'; exit 1; }
[ "$(run "new (require('worker_threads').Worker)('require(\"worker_threads\").parentPort.postMessage(1)', { eval: true }).on('message', (m) => { console.log('worker', m); process.exit() })")" = 'worker 1' ] || { echo 'worker'; exit 1; }
[ "$(run "require('net').connect(1, '127.0.0.1').on('error', (e) => console.log(e.code))")" = EACCES ] || { echo 'socket: not refused'; exit 1; }
# a process with pipes: libuv makes them with socketpair
[ "$(run "console.log(require('child_process').spawnSync('/bin/true').error?.code)")" = EACCES ] || { echo 'socketpair: not refused'; exit 1; }
kill $other
echo 'launcher ok'
