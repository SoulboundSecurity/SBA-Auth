// SPDX-License-Identifier: AGPL-3.0-only
/**
 * SBA-Auth example console: a small admin console you can sign in to, served with the page in
 * example/console.html. Everything it shows is invented; what is real is how each layer is reached.
 *
 *   layer 1  session mode    one signature opens a bounded session; the overview is readable
 *   layer 2  sealed controls one signature per opening. The page makes a fresh P-256 key pair in memory and
 *                            signs an open request whose body is the public key, so the wallet vouches for
 *                            the key. The controls are encrypted to that key (ECDH, HKDF-SHA256,
 *                            AES-256-GCM, node:crypto here and WebCrypto in the page, no library on either
 *                            side). A copy of the request or the reply is useless without the private half,
 *                            which never leaves the tab.
 *   layer 3  one action      one signature per transfer. The sealed controls carry a single-use ticket; a
 *                            transfer names it, so nobody who did not open the envelope can ask for one.
 *
 *   layer 4  another remit   ACID BURN sits in the same envelope and takes the same kind of signature, under its
 *                            own purpose with its own allowlist. A remit here is exactly that: a purpose the
 *                            wallet shows the signer, and the identities allowed to act under it. This setup
 *                            grants it to nobody, so the admin who signed in, opened the envelope and can send
 *                            the transfer is refused, by the same check that let them in everywhere else.
 *
 * The body of every mutation is decoded ONCE into a typed action that throws on any shape it does not know.
 * The summary the signer reads and the handler that runs both come from that one object, so two bodies that
 * would run differently can never show the signer the same text. The ticket is the one field the summary
 * leaves out: it decides whether an action runs, never what runs, and the signed body hash covers it.
 *
 * What the envelope is not: a second factor. The same key signs the opening and the action. It adds a
 * deliberate step, keeps the controls from anyone holding only a session, and makes each opening good for one
 * action. ACID BURN can only be reached through it, so it takes both remits. The arm switch is interface only.
 *
 * State (tickets, single-use nonces, the two counters) lives in this one process and is gone on restart.
 * Faults are answered, never recorded: an example that logs requests would be teaching the wrong thing.
 *
 * Nothing moves on chain: the transfer is simulated and says so.
 *
 * Prereqs: `anvil` on 127.0.0.1:8545, `forge build` done.   Run: npm run console   (http://127.0.0.1:1337/, or PORT=)
 * SBA_CONSOLE_ADMIN=0xYourWallet makes your own wallet the admin: the runner enrolls it on the local chain and
 * computes its allowlist entry from the address. No key is asked for and the page never sends a transaction.
 */
import { createCipheriv, createECDH, createHash, hkdfSync, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type NextFunction, type Request, type Response } from 'express';
import {
  createPublicClient, createWalletClient, getAddress, http, isAddress, keccak256, parseEther, toBytes, zeroHash,
  type Address, type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';
import { sbaSessionAuth, sbaRequestAuth, makeViemPredicate, deriveIdentityLocal, type SbaConfig } from '../server/sba-auth.js';
import { sbaConfigFromEnv } from '../server/sba-env.js';

export const CONSOLE_PURPOSE = 'SBA Example Console';
/** A second remit on the same console. A signature made for one purpose is worthless under the other. */
export const BURN_PURPOSE = 'SBA Example Console: Acid Burn';
const ENVELOPE_INFO = 'sba-example-envelope-v1';
const ENVELOPE_OPEN_MS = 5 * 60 * 1000;
/** An uncompressed P-256 point, base64: 65 bytes. */
const ENVELOPE_KEY_RE = /^[A-Za-z0-9+/]{86,88}={0,2}$/;
/** The key hash of the first Bitcoin block's coinbase output, read as an EVM address. Nobody holds it. */
export const SATOSHI: Address = '0x62e907b15cbf27d5425399ebf6f0fb50ebb88f18';

export type ConsoleAction =
  | { action: 'open'; key: string }
  | { action: 'transfer'; asset: 'WBTC'; amount: '1'; to: Address; ticket: string }
  | { action: 'burn'; target: 'console'; ticket: string };

/** Decode a mutation body into the one action this console knows how to run, or throw. */
export function decodeAction(body: unknown): ConsoleAction {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('not an action');
  const b = body as Record<string, unknown>;
  const only = (...keys: string[]) => {
    const has = (k: string) => Object.prototype.hasOwnProperty.call(b, k);
    if (Object.keys(b).length !== keys.length || !keys.every(has)) throw new Error('unexpected fields');
  };
  if (b.action === 'open') {
    only('action', 'key');
    if (typeof b.key !== 'string' || !ENVELOPE_KEY_RE.test(b.key)) throw new Error('bad key');
    return { action: 'open', key: b.key };
  }
  if (b.action === 'transfer') {
    only('action', 'asset', 'amount', 'to', 'ticket');
    if (b.asset !== 'WBTC' || b.amount !== '1' || b.to !== SATOSHI) throw new Error('not the transfer this console offers');
    if (typeof b.ticket !== 'string' || !/^[0-9a-f]{32}$/.test(b.ticket)) throw new Error('bad ticket');
    return { action: 'transfer', asset: 'WBTC', amount: '1', to: SATOSHI, ticket: b.ticket };
  }
  if (b.action === 'burn') {
    only('action', 'target', 'ticket');
    if (b.target !== 'console') throw new Error('not the burn this console offers');
    if (typeof b.ticket !== 'string' || !/^[0-9a-f]{32}$/.test(b.ticket)) throw new Error('bad ticket');
    return { action: 'burn', target: 'console', ticket: b.ticket };
  }
  throw new Error('unknown action');
}

/** What the signer's wallet shows for an action. It names in full every field that decides what runs, so two
 *  actions that would run differently never share a text. The ticket is left out on purpose: it is a random
 *  value that decides only whether the action runs, and showing it would teach a signer to skim. */
export function summaryOf(a: ConsoleAction): string {
  if (a.action === 'open') return `open the sealed controls for browser key ${a.key}`;
  if (a.action === 'transfer') return `send ${a.amount} ${a.asset} to ${a.to}`;
  return `ACID BURN: self destruct this ${a.target}`;
}

/** Encrypt `plaintext` to the caller's public key. Throws if the key is not a valid point. */
function sealTo(publicKeyB64: string, plaintext: string): { epk: string; iv: string; ct: string } {
  const ours = createECDH('prime256v1');
  ours.generateKeys();
  const shared = ours.computeSecret(Buffer.from(publicKeyB64, 'base64'));
  const key = Buffer.from(hkdfSync('sha256', shared, Buffer.alloc(0), Buffer.from(ENVELOPE_INFO), 32));
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const body = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final(), cipher.getAuthTag()]);
  return { epk: ours.getPublicKey('base64'), iv: iv.toString('base64'), ct: body.toString('base64') };
}

export interface ConsoleOptions {
  rpcUrl: string;
  chainId: number;
  registry: Address;
  allowlist: string[];
  /** The Host names this console answers to, port included. A request that arrives under any other name is
   *  refused, which is what stops another site from reaching a console bound to this machine by pointing a
   *  name of its own at it. */
  hosts: string[];
  /** Identities that hold the Acid Burn remit. Left out, nobody does, which is the point of the example. */
  burnAllowlist?: string[];
  /** What a wallet needs in order to add a local chain it has not seen. Local chains only. */
  localChain?: { chainName: string; rpcUrls: string[]; nativeCurrency: { name: string; symbol: string; decimals: number } };
}

/** The policy's name for one inline block: the hash of exactly the bytes between its tags. */
function pinned(page: string, tag: 'script' | 'style'): string {
  const blocks = [...page.matchAll(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`, 'g'))];
  if (blocks.length !== 1) throw new Error(`console.html must hold exactly one <${tag}> block`);
  return `'sha256-${createHash('sha256').update(blocks[0][1], 'utf8').digest('base64')}'`;
}

export function createConsole(options: ConsoleOptions) {
  const client = createPublicClient({ transport: http(options.rpcUrl) });
  const env = sbaConfigFromEnv({
    SBA_CHAIN_ID: String(options.chainId),
    SBA_REGISTRY: options.registry,
    SBA_PURPOSE: CONSOLE_PURPOSE,
    SBA_IDENTITY_SALT: 'SBA_SALT_V1',
    SBA_ALLOWLIST: options.allowlist.join(','),
  });
  const config: SbaConfig = {
    ...env,
    predicate: makeViemPredicate(client, env.verifyingContract),
    // a body this console does not recognise throws here, and a throw denies
    summaryOf: (req) => summaryOf(decodeAction(req.body)),
  };
  const session = sbaSessionAuth(config);
  const signed = sbaRequestAuth(config);
  // the same registry, chain and checks; a different purpose and a different list of who may act under it
  const burnHolders = options.burnAllowlist ?? [];
  const burn = sbaRequestAuth({ ...config, purpose: BURN_PURPOSE, allowlist: burnHolders });

  /** ticket -> who opened the envelope and until when. In memory, single-use, swept on every opening. */
  const tickets = new Map<string, { identity: string; expiresAt: number }>();
  const startedAt = Date.now();
  let opened = 0;
  let sent = 0;

  /** The identity the library verified for this request, or null. Never a default: a route that somehow ran
   *  without verification has no identity, and nothing below acts for no one. */
  const identityOf = (req: Request): string | null => {
    const id = req.sbaAuth?.identityId;
    return typeof id === 'string' && id.length > 0 ? id : null;
  };

  /** Spend a ticket: true only if this identity opened an envelope that is still open. Single-use either way. */
  const spend = (ticket: string, identity: string): boolean => {
    const held = tickets.get(ticket);
    tickets.delete(ticket);
    return !!held && held.expiresAt >= Date.now() && held.identity === identity;
  };

  /** A fixed window per remote address, mounted before verification as the library asks: a well-formed request
   *  signed by any key at all costs a chain read. Enough for an example on one machine; a deployment brings its own. */
  const WINDOW_MS = 60_000;
  const WINDOW_MAX = 120;
  const windows = new Map<string, { count: number; resetAt: number }>();
  const limit = (req: Request, res: Response, next: NextFunction) => {
    const now = Date.now();
    const from = req.socket.remoteAddress ?? '';
    let w = windows.get(from);
    if (!w || w.resetAt <= now) {
      if (windows.size >= 1000) for (const [k, v] of windows) if (v.resetAt <= now) windows.delete(k);
      if (windows.size >= 1000) return void res.status(429).json({ error: 'slow down' });
      w = { count: 0, resetAt: now + WINDOW_MS };
      windows.set(from, w);
    }
    if (++w.count > WINDOW_MAX) return void res.status(429).json({ error: 'slow down' });
    next();
  };

  // The page is one file. Its script and its style are named in the policy by hash, so the browser runs this
  // script and nothing else: no injected inline script, no other origin, no eval. It may talk to this origin only.
  const page = readFileSync(new URL('./console.html', import.meta.url), 'utf8');
  const policy = [
    "default-src 'none'", `script-src ${pinned(page, 'script')}`, `style-src ${pinned(page, 'style')}`,
    "connect-src 'self'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'",
  ].join('; ');

  const hosts = new Set(options.hosts.map((h) => h.toLowerCase()));
  const app = express();
  app.disable('x-powered-by');
  app.use((req, res, next) => {
    if (!hosts.has(String(req.headers.host ?? '').toLowerCase())) return void res.status(421).json({ error: 'bad request' });
    res.setHeader('Content-Security-Policy', policy);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cache-Control', 'no-store');
    next();
  });
  app.use('/console', limit);
  app.use(express.json({
    limit: '4kb',
    verify: (req, _res, buf) => { (req as { rawBody?: string }).rawBody = buf.toString('utf8'); },
  }));

  app.get('/', (_req, res) => res.type('html').send(page));
  // none of this is secret: it is what the page needs in order to ask the wallet for the right signature
  app.get('/config.json', (_req, res) => res.json({
    chainId: options.chainId, registry: options.registry, purpose: CONSOLE_PURPOSE,
    localChain: options.localChain ?? null, envelopeOpenMs: ENVELOPE_OPEN_MS,
  }));

  // layer 1: a session reads the overview. Every number in it is invented.
  app.get('/console/overview', session, (req, res) => {
    const up = Math.floor((Date.now() - startedAt) / 1000);
    res.json({
      as: req.sbaAuth?.identityId,
      uptimeSeconds: up,
      tiles: [
        { label: 'packets inspected', value: 48_211_907 + up * 317 },
        { label: 'handshakes refused', value: 12_044 + Math.floor(up / 3) },
        // the two real numbers on the page: counted after the work, in this process, since it started
        { label: 'envelopes opened', value: opened },
        { label: 'transfers simulated', value: sent },
      ],
    });
  });

  // layer 2: open the sealed controls. The signature covers the body, and the body is the browser's public key.
  app.post('/console/vault/open', signed, (req, res) => {
    const a = decodeAction(req.body);
    const identity = identityOf(req);
    if (!identity) return void res.status(403).json({ error: 'the envelope is sealed' });
    if (a.action !== 'open') return void res.status(400).json({ error: 'not an open' });
    const now = Date.now();
    for (const [t, held] of tickets) if (held.expiresAt < now) tickets.delete(t);
    const ticket = randomBytes(16).toString('hex');
    const expiresAt = now + ENVELOPE_OPEN_MS;
    let sealed: ReturnType<typeof sealTo>;
    try {
      sealed = sealTo(a.key, JSON.stringify({
        ticket, expiresAt,
        control: { label: 'TREASURY RELEASE', asset: 'WBTC', amount: '1', to: SATOSHI, recipient: 'Satoshi' },
        burn: { label: 'ACID BURN', does: 'self destruct this console', target: 'console', remit: BURN_PURPOSE, holders: burnHolders.length },
        note: 'Simulated. No token exists here and none will move.',
      }));
    } catch {
      return void res.status(400).json({ error: 'the key is not a valid point' });
    }
    // the ticket exists only once there is an envelope to carry it
    tickets.set(ticket, { identity, expiresAt });
    opened++;                                      // envelopes sealed and returned; the server cannot see one opened
    res.json({ sealed });
  });

  // layer 3: one transfer, one signature, one ticket from an envelope this admin opened.
  app.post('/console/vault/transfer', signed, (req, res) => {
    const a = decodeAction(req.body);
    if (a.action !== 'transfer') return void res.status(400).json({ error: 'not a transfer' });
    const identity = identityOf(req);
    if (!identity || !spend(a.ticket, identity)) return void res.status(403).json({ error: 'the envelope is sealed' });
    sent++;
    res.json({
      ok: true, simulated: true, did: summaryOf(a), as: identity,
      reference: `SIM-${randomBytes(4).toString('hex').toUpperCase()}`,
      note: 'Simulated. No token moved.',
    });
  });

  // layer 4: the same envelope, another remit. Whoever reaches this handler holds it; in this setup nobody does,
  // and the refusal comes from the library before this line, with the answer it gives every refusal.
  app.post('/console/vault/burn', burn, (req, res) => {
    const a = decodeAction(req.body);
    if (a.action !== 'burn') return void res.status(400).json({ error: 'not a burn' });
    const identity = identityOf(req);
    if (!identity || !spend(a.ticket, identity)) return void res.status(403).json({ error: 'the envelope is sealed' });
    res.json({
      ok: true, simulated: true, did: summaryOf(a), as: identity,
      reference: `SIM-${randomBytes(4).toString('hex').toUpperCase()}`,
      note: 'Simulated. Nothing was destroyed.',
    });
  });

  // a body that is not JSON, or is too large, gets the same short answer as anything else that is malformed
  app.use((_err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    res.status(400).json({ error: 'bad request' });
  });

  return { app, config };
}

// ── local runner ─────────────────────────────────────────────────────────────────────────────────
// Enrollment is the one thing a wallet must do for itself: the registry mints to msg.sender and to nobody else.
// The identity it mints is keccak256(wallet, salt, chainId), so the allowlist entry is computed from the address
// alone. This runner needs no minting screen: on a local anvil chain it sends the wallet's own enrollment by
// impersonation, which takes no key and exists on no real chain. It refuses to run against anything else.
// On a real chain the wallet sends that one transaction itself; see "Deployment model" in the README.

// anvil's published accounts 0 (deploys the registry; the admin when none is named) and 1 (enrolled, never allowlisted)
const DEPLOYER_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80' as Hex;
const STRANGER_KEY = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d' as Hex;

async function main() {
  const rpcUrl = process.env.RPC_URL ?? 'http://127.0.0.1:8545';
  const port = Number(process.env.PORT ?? 1337);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('PORT must be a port number');
  const artifact = JSON.parse(readFileSync(new URL('../out/SoulboundAuthToken.sol/SoulboundAuthToken.json', import.meta.url), 'utf8'));
  const deployer = privateKeyToAccount(DEPLOYER_KEY);
  const stranger = privateKeyToAccount(STRANGER_KEY);
  const transport = http(rpcUrl);
  const pub = createPublicClient({ chain: foundry, transport, pollingInterval: 100 });
  const rpc = (method: string, params: unknown[]) => pub.request({ method: method as never, params: params as never });

  // local only: a chain with another id, or a node that will not impersonate, stops the runner here
  if ((await pub.getChainId()) !== foundry.id) throw new Error(`the example console runs on a local anvil chain (id ${foundry.id}) only`);

  // SBA_CONSOLE_ADMIN=0xYourWallet (comma-separated for several) names the admins. With none named, anvil's account 0 is the admin.
  const named = (process.env.SBA_CONSOLE_ADMIN ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  for (const a of named) if (!isAddress(a)) throw new Error(`SBA_CONSOLE_ADMIN: ${a} is not an address`);
  const admins = [...new Set((named.length ? named : [deployer.address]).map((a) => getAddress(a)))];

  /** Wait for a setup transaction and stop the runner if it did not succeed: a console that starts over a
   *  failed deploy or a failed enrollment refuses its own admin and cannot say why. */
  const mined = async (hash: Hex) => {
    const receipt = await pub.waitForTransactionReceipt({ hash });
    if (receipt.status !== 'success') throw new Error(`setup transaction ${hash} did not succeed`);
    return receipt;
  };

  const from = (account: Address | typeof deployer) => createWalletClient({ account, chain: foundry, transport });
  const registry = (await mined(await from(deployer).deployContract({
    abi: artifact.abi, bytecode: artifact.bytecode.object as Hex, args: [deployer.address, '0x0000000000000000000000000000000000000000'],
  }))).contractAddress as Address;
  const eulaHash = keccak256(toBytes('SBA example terms v1'));
  await mined(await from(deployer).writeContract({ address: registry, abi: artifact.abi, functionName: 'setEulaHash', args: [eulaHash] }));

  for (const wallet of [...admins, stranger.address]) {
    await rpc('anvil_setBalance', [wallet, `0x${parseEther('10').toString(16)}`]);
    await rpc('anvil_impersonateAccount', [wallet]);
    try {
      await mined(await from(wallet).writeContract({
        address: registry, abi: artifact.abi, functionName: 'mintIdentity', args: [zeroHash, eulaHash, '0x'],
      }));
    } finally {
      // whatever happened, the node stops signing for a wallet it holds no key for
      await rpc('anvil_stopImpersonatingAccount', [wallet]);
    }
  }

  // the page may hand a wallet the node's address so it can add the chain, but only an address on this machine:
  // an RPC URL that points anywhere else may carry a credential, and the page is served to whoever asks
  const onThisMachine = ['127.0.0.1', 'localhost', '[::1]'].includes(new URL(rpcUrl).hostname);
  const { app } = createConsole({
    rpcUrl, chainId: foundry.id, registry,
    allowlist: admins.map((a) => deriveIdentityLocal(a, 'SBA_SALT_V1', foundry.id)),
    hosts: [`127.0.0.1:${port}`, `localhost:${port}`],
    localChain: onThisMachine
      ? { chainName: 'Anvil (local)', rpcUrls: [rpcUrl], nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 } }
      : undefined,
  });
  // this machine only: bound to the loopback address, and answering to its own two names and no other
  const server = app.listen(port, '127.0.0.1', () => {
    console.log(`registry ${registry} on chain ${foundry.id}`);
    console.log(named.length
      ? `admin: ${admins.join(', ')}`
      : `admin: ${admins[0]} (anvil's published account: anyone can sign as it. Name your own with SBA_CONSOLE_ADMIN)`);
    console.log(`enrolled, not allowlisted: ${stranger.address}`);
    console.log(`console: http://127.0.0.1:${port}/`);
  });
  server.on('error', (err: NodeJS.ErrnoException) => {
    console.error(err.code === 'EADDRINUSE' ? `port ${port} is taken; set PORT to another one` : err.message);
    process.exit(1);
  });
}

// run only when this file is the script itself, compared by full path, never when something imports it
if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  // the short form of a client error names what failed without repeating the RPC URL
  main().catch((e: { shortMessage?: string; message?: string }) => { console.error(e?.shortMessage ?? e?.message ?? 'the console did not start'); process.exit(1); });
}
