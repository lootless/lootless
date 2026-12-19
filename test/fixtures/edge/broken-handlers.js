// Fails at import: the pool must back off instead of restarting sandboxes in a loop.
console.error("starting");
throw new Error("boom at import");
