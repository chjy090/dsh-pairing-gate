import assert from 'node:assert/strict';
import test from 'node:test';

import { createLaunchTokenUrlResolver } from '../lib/index.js';

const UPSTREAM = 'https://upstream.example:3080/';

function makeCtx({ connection, webServer } = {}) {
  const listeners = new Map();
  let emits = 0;
  const ctx = {
    connection,
    get(name) {
      return name === 'webServer' ? webServer : undefined;
    },
    on(name, listener) {
      const list = listeners.get(name) ?? [];
      list.push(listener);
      listeners.set(name, list);
      return () => {};
    },
    emit(...args) {
      emits++;
      let index = 0;
      if (typeof args[0] === 'object' && args[0] !== null) index = 1;
      const name = args[index];
      const rest = args.slice(index + 1);
      for (const listener of listeners.get(name) ?? []) listener(...rest);
    }
  };
  return { ctx, listeners, getEmits: () => emits };
}

function addHostAuthListener(listeners, token = 'launch-token') {
  const list = listeners.get('webserver/entry-url') ?? [];
  list.push((baseUrl, entries) => {
    entries.push({ label: 'dsh web', url: `${baseUrl}?token=${token}`, open: true });
  });
  listeners.set('webserver/entry-url', list);
}

test('0.2.x: authenticatedUrl(baseUrl) keeps working', () => {
  const { ctx } = makeCtx({ connection: { authenticatedUrl: (base) => `mock://${base}?token=old` } });
  const resolve = createLaunchTokenUrlResolver(ctx, UPSTREAM, {});
  assert.equal(resolve(), `mock://${UPSTREAM}?token=old`);
});

test('0.3.0: startup entry pushed after the resolver listener is still seen', async () => {
  const { ctx, listeners, getEmits } = makeCtx({ connection: {}, webServer: {} });
  const resolve = createLaunchTokenUrlResolver(ctx, UPSTREAM, {});
  // host-authentication-token registers after us: at emit time our listener
  // runs first, so it may only read the entries once the emit has completed.
  addHostAuthListener(listeners, 'startup-token');
  const entries = [];
  ctx.emit(ctx.get('webServer'), 'webserver/entry-url', 'https://public.example:3080/', entries);
  await Promise.resolve();
  assert.equal(resolve(), `${UPSTREAM}?token=startup-token`);
  assert.equal(getEmits(), 1);
});

test('0.3.0: startup entry from another origin is rewritten to the upstream origin', async () => {
  const { ctx, listeners } = makeCtx({ connection: {}, webServer: {} });
  const resolve = createLaunchTokenUrlResolver(ctx, UPSTREAM, {});
  const list = listeners.get('webserver/entry-url') ?? [];
  list.push((_baseUrl, entries) => {
    entries.push({ label: 'dsh web', url: 'http://127.0.0.1:3090/?token=tok&extra=1', open: true });
  });
  listeners.set('webserver/entry-url', list);
  ctx.emit({}, 'webserver/entry-url', 'http://127.0.0.1:3090/', []);
  await Promise.resolve();
  assert.equal(resolve(), `${UPSTREAM}?token=tok&extra=1`);
});

test('0.3.0: on-demand emit is used when the startup event was missed', () => {
  const { ctx, listeners, getEmits } = makeCtx({ connection: {}, webServer: {} });
  const resolve = createLaunchTokenUrlResolver(ctx, UPSTREAM, {});
  addHostAuthListener(listeners, 'on-demand-token');
  assert.equal(resolve(), `${UPSTREAM}?token=on-demand-token`);
  assert.equal(getEmits(), 1);
  // cached after the first success
  assert.equal(resolve(), `${UPSTREAM}?token=on-demand-token`);
  assert.equal(getEmits(), 1);
});

test('0.3.0: a token-bearing entry from another plugin is not picked', () => {
  const { ctx, listeners } = makeCtx({ connection: {}, webServer: {} });
  const resolve = createLaunchTokenUrlResolver(ctx, UPSTREAM, {});
  const list = listeners.get('webserver/entry-url') ?? [];
  list.push((_baseUrl, entries) => {
    entries.push({ label: 'other', url: 'http://other.example:9999/?token=wrong' });
  });
  listeners.set('webserver/entry-url', list);
  assert.throws(() => resolve(), /launch token URL unavailable/);
});

test('0.3.0: clear error when neither API nor entry is available', () => {
  const { ctx } = makeCtx({ connection: {} });
  const resolve = createLaunchTokenUrlResolver(ctx, UPSTREAM, {});
  assert.throws(() => resolve(), /launch token URL unavailable/);
});
