/**
 * Cordis plugin entry for dsh-pairing-gate.
 *
 * Startup failures are logged and swallowed on purpose: this plugin is loaded
 * during boot, and a bad optional configuration must not take down the whole
 * Harness. A damaged runtime `network.json` is the one recoverable exception:
 * it is reported with recovery instructions and the front door keeps starting
 * on the bundle config (see `resolveConfigWithNetworkFallback`).
 */

import { gatewayConfig, resolveConfigWithNetworkFallback } from './config.js';
import { DshSessionProvider } from './dsh-session.js';
import { createGateway } from './gateway.js';
import { StateStore } from './store.js';

export const name = 'dsh-pairing-gate';
export const inject = ['connection'];

const logger = {
  info: (...args) => console.log(...args),
  warn: (...args) => console.warn(...args),
  error: (...args) => console.error(...args)
};

/**
 * Resolve the upstream dsh launch-token URL across DSH releases.
 *
 * DSH 0.2.x exposes `ctx.connection.authenticatedUrl(baseUrl)`. DSH 0.3.0
 * removed it and publishes the browser entry URL through the
 * `webserver/entry-url` event instead; `host-authentication-token` pushes the
 * `dsh web` entry synchronously, but listener registration order is not
 * guaranteed (the auth plugin usually registers first). Therefore:
 *   - read startup entries in a microtask, after every listener has pushed;
 *   - if still missing at call time, request the entries on demand (the event
 *     is a synchronous collect-style emit, safe to repeat).
 * The resulting URL pins the upstream origin (cookie authority) while keeping
 * the launch token query parameter.
 *
 * @param {import('@cordisjs/core').Context} ctx
 * @param {string} upstreamBaseUrl
 * @param {{warn?: Function}} logger
 * @returns {() => string}
 */
export function createLaunchTokenUrlResolver(ctx, upstreamBaseUrl, logger) {
  const pickLaunchEntry = (entries) => {
    if (!Array.isArray(entries)) return null;
    let upstreamOrigin = '';
    try {
      upstreamOrigin = new URL(upstreamBaseUrl).origin;
    } catch {
      upstreamOrigin = '';
    }
    for (const entry of entries) {
      if (entry === null || typeof entry !== 'object' || typeof entry.url !== 'string') continue;
      let entryUrl;
      try {
        entryUrl = new URL(entry.url);
      } catch {
        continue;
      }
      if (!entryUrl.searchParams.has('token')) continue;
      if (entry.label !== 'dsh web' && entryUrl.origin !== upstreamOrigin) continue;
      const out = new URL(upstreamBaseUrl);
      for (const [key, value] of entryUrl.searchParams) out.searchParams.set(key, value);
      return out.toString();
    }
    return null;
  };
  let entryTokenUrl = null;
  ctx.on('webserver/entry-url', (_baseUrl, entries) => {
    queueMicrotask(() => {
      if (entryTokenUrl !== null) return;
      const found = pickLaunchEntry(entries);
      if (found !== null) entryTokenUrl = found;
    });
  });
  return () => {
    const connection = ctx.connection;
    if (connection !== undefined && connection !== null && typeof connection.authenticatedUrl === 'function') {
      return connection.authenticatedUrl(upstreamBaseUrl);
    }
    if (entryTokenUrl !== null) return entryTokenUrl;
    const entries = [];
    try {
      const webServer = typeof ctx.get === 'function' ? ctx.get('webServer') : undefined;
      if (webServer !== undefined && webServer !== null) {
        ctx.emit(webServer, 'webserver/entry-url', upstreamBaseUrl, entries);
      } else {
        ctx.emit('webserver/entry-url', upstreamBaseUrl, entries);
      }
    } catch (error) {
      logger.warn?.(`auth-gate: webserver/entry-url request failed: ${error?.message ?? error}`);
    }
    const found = pickLaunchEntry(entries);
    if (found !== null) {
      entryTokenUrl = found;
      return found;
    }
    throw new Error('launch token URL unavailable: ctx.connection.authenticatedUrl is absent and no webserver/entry-url with a launch token is available');
  };
}

/**
 * @param {import('@cordisjs/core').Context} ctx
 * @param {Record<string, unknown>} config
 */
export async function apply(ctx, config) {
  let store;
  let gateway;
  try {
    const resolved = await resolveConfigWithNetworkFallback(config ?? {}, { env: process.env, logger });
    store = await StateStore.open({
      stateDir: resolved.stateDir,
      adminKeyFile: resolved.adminKeyFile,
      logger
    });
    const launchTokenUrl = createLaunchTokenUrlResolver(ctx, resolved.upstreamBaseUrl, logger);
    const dshSession = new DshSessionProvider({
      // The launch token is exchanged server-side; it never reaches a browser.
      tokenUrl: launchTokenUrl,
      insecureTls: resolved.upstreamInsecureTls,
      logger
    });
    gateway = createGateway({
      config: gatewayConfig(resolved),
      store,
      dshSession,
      tls: resolved.tls,
      fingerprint: resolved.fingerprint,
      logger
    });
    ctx.effect(
      () => () => gateway.close().catch((error) => logger.error(`auth-gate: shutdown failed: ${error.message}`)),
      'dsh-pairing-gate: gateway'
    );
    await gateway.listen();
  } catch (error) {
    logger.error(`auth-gate: failed to start: ${error?.message ?? error}`);
    if (gateway !== undefined) {
      try {
        await gateway.close();
      } catch {
        // already logged above; do not throw out of a boot path
      }
    } else if (store !== undefined) {
      try {
        await store.close();
      } catch {
        // ignore
      }
    }
  }
}
