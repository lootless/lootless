/**
 * An event callback given by the app, as a function that never fails: one that throws, or an async one whose promise
 * rejects (its log server is down), must not break the request, and an unhandled rejection would end the process.
 */
export function eventSink(callback) {
  return (event) => {
    try {
      const result = callback(event);
      if (typeof result?.then === 'function') result.then(undefined, () => {});
    } catch {
      /* the callback's own problem */
    }
  };
}
