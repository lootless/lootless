// Lootless wasm tier: a minimal QuickJS embedding.
//
// What the sandboxed code can reach is exactly what this file exposes:
//   - __input: a string (the request as JSON)
//   - __call(op, argsJson): returns a promise; the host performs the broker call and resolves it later
// quickjs-libc (std/os modules, files, timers) is not linked, so there is no I/O of any kind inside.
// The capability token never enters the sandbox: the host attaches it to broker calls.
//
// One runtime at a time per wasm instance: lj_start creates a fresh JSRuntime, lj_end destroys it.
// The host never runs two requests in the same instance concurrently.
#include <stdlib.h>
#include <string.h>
#include "quickjs.h"

#define IMPORT(name) __attribute__((import_module("lootless"), import_name(name)))
#define EXPORT(name) __attribute__((export_name(name)))

IMPORT("call") void host_call(int id, const char *op, int op_len, const char *args, int args_len);
IMPORT("interrupt") int host_interrupt(void);

#define MAX_CALLS 64

enum { LJ_PENDING = 0, LJ_OK = 1, LJ_ERROR = 2, LJ_FAILED = 3 };

static JSRuntime *rt;
static JSContext *ctx;
static JSValue resolvers[MAX_CALLS][2];
static int ncalls;
static JSValue result;
static char *out;
static size_t out_len;

EXPORT("lj_alloc") void *lj_alloc(size_t n) { return malloc(n ? n : 1); }
EXPORT("lj_free") void lj_free(void *p) { free(p); }
EXPORT("lj_out_ptr") const char *lj_out_ptr(void) { return out; }
EXPORT("lj_out_len") size_t lj_out_len(void) { return out_len; }

static void set_out(const char *s, size_t n) {
  free(out);
  out = malloc(n + 1);
  if (!out) { out_len = 0; return; }
  memcpy(out, s, n);
  out[n] = 0;
  out_len = n;
}

static void set_out_value(JSValueConst v) {
  size_t n;
  const char *s = JS_ToCStringLen(ctx, &n, v);
  if (s) {
    set_out(s, n);
    JS_FreeCString(ctx, s);
  } else {
    JS_FreeValue(ctx, JS_GetException(ctx));
    set_out("error", 5);
  }
}

static int fail_with_exception(void) {
  JSValue e = JS_GetException(ctx);
  set_out_value(e);
  JS_FreeValue(ctx, e);
  return LJ_ERROR;
}

static int on_interrupt(JSContext *c, void *opaque) {
  (void)c;
  (void)opaque;
  return host_interrupt();
}

static JSValue js_call(JSContext *c, JSValueConst this_val, int argc, JSValueConst *argv) {
  (void)this_val;
  if (argc < 2) return JS_ThrowTypeError(c, "__call(op, argsJson)");
  if (ncalls >= MAX_CALLS) return JS_ThrowRangeError(c, "too many broker calls");
  size_t ol, al;
  const char *op = JS_ToCStringLen(c, &ol, argv[0]);
  if (!op) return JS_EXCEPTION;
  const char *args = JS_ToCStringLen(c, &al, argv[1]);
  if (!args) {
    JS_FreeCString(c, op);
    return JS_EXCEPTION;
  }
  JSValue funcs[2];
  JSValue p = JS_NewPromiseCapability(c, funcs);
  if (!JS_IsException(p)) {
    int id = ncalls++;
    resolvers[id][0] = funcs[0];
    resolvers[id][1] = funcs[1];
    host_call(id, op, (int)ol, args, (int)al);
  }
  JS_FreeCString(c, op);
  JS_FreeCString(c, args);
  return p;
}

static int settle(void) {
  JSContext *c1;
  int r;
  while ((r = JS_ExecutePendingJob(rt, &c1)) > 0) {
  }
  if (r < 0) return fail_with_exception();
  switch (JS_PromiseState(ctx, result)) {
    case JS_PROMISE_PENDING:
      return LJ_PENDING;
    case JS_PROMISE_FULFILLED: {
      JSValue v = JS_PromiseResult(ctx, result);
      set_out_value(v);
      JS_FreeValue(ctx, v);
      return LJ_OK;
    }
    case JS_PROMISE_REJECTED: {
      JSValue v = JS_PromiseResult(ctx, result);
      set_out_value(v);
      JS_FreeValue(ctx, v);
      return LJ_ERROR;
    }
    default:
      set_out("not a promise", 13);
      return LJ_ERROR;
  }
}

EXPORT("lj_end") void lj_end(void) {
  if (ctx) {
    for (int i = 0; i < ncalls; i++) {
      JS_FreeValue(ctx, resolvers[i][0]);
      JS_FreeValue(ctx, resolvers[i][1]);
    }
    JS_FreeValue(ctx, result);
    JS_FreeContext(ctx);
  }
  if (rt) JS_FreeRuntime(rt);
  rt = NULL;
  ctx = NULL;
  ncalls = 0;
  result = JS_UNDEFINED;
}

// Returns LJ_PENDING (broker calls outstanding), LJ_OK (out = JSON string), LJ_ERROR (out = message), LJ_FAILED.
EXPORT("lj_start") int lj_start(const char *src, size_t src_len, const char *input, size_t input_len, size_t mem_limit, size_t stack_limit) {
  lj_end();
  rt = JS_NewRuntime();
  if (!rt) return LJ_FAILED;
  JS_SetMemoryLimit(rt, mem_limit);
  JS_SetMaxStackSize(rt, stack_limit);
  JS_SetInterruptHandler(rt, on_interrupt, NULL);
  ctx = JS_NewContext(rt);
  if (!ctx) return LJ_FAILED;
  JSValue g = JS_GetGlobalObject(ctx);
  JS_SetPropertyStr(ctx, g, "__input", JS_NewStringLen(ctx, input, input_len));
  JS_SetPropertyStr(ctx, g, "__call", JS_NewCFunction(ctx, js_call, "__call", 2));
  JS_FreeValue(ctx, g);
  result = JS_Eval(ctx, src, src_len, "<handler>", JS_EVAL_TYPE_GLOBAL);
  if (JS_IsException(result)) {
    result = JS_UNDEFINED;
    return fail_with_exception();
  }
  return settle();
}

EXPORT("lj_resolve") int lj_resolve(int id, int ok, const char *data, size_t len) {
  if (!ctx || id < 0 || id >= ncalls || JS_IsUndefined(resolvers[id][0])) return LJ_FAILED;
  JSValue arg = JS_NewStringLen(ctx, data, len);
  JSValue r = JS_Call(ctx, resolvers[id][ok ? 0 : 1], JS_UNDEFINED, 1, &arg);
  JS_FreeValue(ctx, r);
  JS_FreeValue(ctx, arg);
  JS_FreeValue(ctx, resolvers[id][0]);
  JS_FreeValue(ctx, resolvers[id][1]);
  resolvers[id][0] = JS_UNDEFINED;
  resolvers[id][1] = JS_UNDEFINED;
  return settle();
}
