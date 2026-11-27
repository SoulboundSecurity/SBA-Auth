// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Minimal SBA-Auth example server. Reads are session-gated; mutations
 * are request-gated: each call needs its own wallet signature bound to
 * method + full URL + body bytes + a server-verified summary. The same
 * mutation is exposed twice, at the root and under a mounted router, to
 * show that the signed path is the full original URL. Run end-to-end via
 * `npm run demo`.
 */

import express from 'express';
import { createPublicClient, http, type Address } from 'viem';
import {
  sbaSessionAuth,
  sbaRequestAuth,
  makeViemPredicate,
  type SbaConfig,
} from '../server/sba-auth.js';
import { sbaConfigFromEnv } from '../server/sba-env.js';

export const EXAMPLE_PURPOSE = 'SBA Example Console';

export interface ExampleServerOptions {
  rpcUrl: string;
  chainId: number;
  registry: Address;
  allowlist: string[];
  salt?: string;
  /** Default true. The demo sets false once to show that a request
   *  carrying a body with no raw-body capture is denied. */
  captureRawBody?: boolean;
  nonceCacheMax?: number;
}

/** What this example can be asked to do: nothing, or one named action. */
export type ExampleAction = { kind: 'none' } | { kind: 'named'; name: string };

/** Decode a parsed body ONCE into the action it asks for, or throw. Two
 *  shapes exist: an empty object (no action) and exactly `{ action }`
 *  with a non-empty string. Anything else is not an action this example
 *  knows, and it has no summary: `summaryOf` throws and the gate denies.
 *  The summary and the handler both read the decoded action and nothing
 *  else, so two bodies the handler would treat differently can never
 *  show the signer the same text. */
export function decodeAction(body: unknown): ExampleAction {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('not an action');
  const keys = Object.keys(body);
  if (keys.length === 0) return { kind: 'none' };
  const name = (body as { action?: unknown }).action;
  if (keys.length !== 1 || keys[0] !== 'action' || typeof name !== 'string' || name.length === 0) {
    throw new Error('not an action');
  }
  return { kind: 'named', name };
}

/** The human-readable summary the signer sees and the server re-derives
 *  from the parsed body. Deployments write one per action shape. */
export function summarize(body: unknown): string {
  const action = decodeAction(body);
  return action.kind === 'none' ? 'no action' : `action: ${action.name}`;
}

export function createApp(options: ExampleServerOptions) {
  const client = createPublicClient({ transport: http(options.rpcUrl) });
  const salt = options.salt ?? 'SBA_SALT_V1';

  // The five non-secret deployment values travel as an environment
  // record, exactly as a real deployment reads them from its env file.
  const env = sbaConfigFromEnv({
    SBA_CHAIN_ID: String(options.chainId),
    SBA_REGISTRY: options.registry,
    SBA_PURPOSE: EXAMPLE_PURPOSE,
    SBA_IDENTITY_SALT: salt,
    SBA_ALLOWLIST: options.allowlist.join(','),
  });
  const config: SbaConfig = {
    ...env,
    predicate: makeViemPredicate(client, env.verifyingContract),
    summaryOf: (req) => summarize(req.body),
    nonceCacheMax: options.nonceCacheMax,
  };

  const sessionAuth = sbaSessionAuth(config);
  const requestAuth = sbaRequestAuth(config);

  const app = express();
  app.use(express.json(
    options.captureRawBody === false
      ? {}
      : { verify: (req, _res, buf) => { (req as { rawBody?: string }).rawBody = buf.toString('utf8'); } },
  ));

  app.get('/admin/status', sessionAuth, (req, res) => {
    res.json({ ok: true, as: req.sbaAuth?.identityId, mode: req.sbaAuth?.mode });
  });

  // The handler executes from the decoded action, never from req.body.
  const act: express.RequestHandler = (req, res) => {
    const action = decodeAction(req.body);
    res.json({ ok: true, did: action.kind === 'named' ? action.name : null, as: req.sbaAuth?.identityId, mode: req.sbaAuth?.mode });
  };
  app.post('/admin/action', requestAuth, act);

  const mounted = express.Router();
  mounted.post('/action', requestAuth, act);
  app.use('/console', mounted);

  return { app, sessionAuth, config };
}
