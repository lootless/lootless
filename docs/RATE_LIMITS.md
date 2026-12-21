# Rate limits

The app, a route, and Shield each take `rateLimit: { windowMs, max }`: at most `max` requests per client in a fixed window, then `429` with `Retry-After`. An IPv6 client is counted by its /64.

Counts live in the process's memory by default, at most `maxKeys` clients (100,000). Each instance then has a limit of its own: behind a load balancer, four instances let a client make four times `max` requests.

## One limit for every instance: `store`

Pass a store that all instances share. It has one method, which adds a request to the key's current window:

```js
const app = createApp({
  rateLimit: { windowMs: 60_000, max: 300, store },   // the same for a route, and for createShield
});

// increment(key, windowMs) → { count, resetMs }, or a promise of it:
//   count    requests in the window so far, this one included
//   resetMs  milliseconds until the window ends
```

With Redis (here through `ioredis`), in one script so that a key is never left without an expiry:

```js
const COUNT = `
  local n = redis.call('INCR', KEYS[1])
  if redis.call('PTTL', KEYS[1]) < 0 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
  return { n, redis.call('PTTL', KEYS[1]) }`;

const store = {
  async increment(key, windowMs) {
    const [count, resetMs] = await redis.eval(COUNT, 1, `myapp:${key}`, windowMs);
    return { count, resetMs };
  },
};
```

Keys are `lootless:<scope>:<client>`, where the scope is `app`, `shield`, or `route POST /login`, so limiters that share a store count apart. Two apps on one Redis would share these keys (`app`, `shield`, and routes with the same pattern): add a prefix of your own, as above. Under an egress allow list, the store's address must be in it.

## When the store fails

The store is asked before the request goes on, for at most `storeTimeoutMs` (100 by default) per limiter: a request to a route with a limit of its own asks twice. When it throws, rejects, answers late, or answers something else, this process counts the request in its own memory, with the same `max`: a store that is down neither lifts the limit nor refuses every client, but until it is back the limit is per instance again, and starts from zero. What was counted here is not added to the store afterwards, so in a window with an outage a client may make up to `max` requests per instance on top of `max`. The store is asked again after a second, by one request at a time until it answers, and `rate_limit_store_error` is reported (`onSecurityEvent`, or Shield's `onEvent`) at most every 10 seconds per limiter.

A fixed window lets a client make up to twice `max` requests around the moment one window ends and the next begins.
