import { Injectable, Logger, Optional, OnApplicationBootstrap } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { ethers } from "ethers";
import { CapabilityRegistry } from "../capability/capability-registry.service.js";
import { bumpedFees } from "../../utils/gas.util.js";
import { FacilitatorRequestDto } from "./dto/facilitator.dto.js";
import {
  SEPOLIA_DEFAULTS,
  X402_FACILITATOR_ABI,
  ERC1271_ABI,
  ERC1271_MAGIC_VALUE,
  X402_AUTH_TYPES,
  RECEIVE_WITH_AUTH_TYPES,
  getX402FacilitatorDomain,
  getEip3009TokenDomain,
  computeX402NonceKey,
  computeEip3009Nonce,
  computeSettlementId,
  parseMinAmounts,
  TOKEN_DOMAIN_ABI,
  rejectUnsupportedScheme,
  toNetworkId,
  type SettlementScheme,
  type VerifyResult,
  type SettleResult,
} from "./x402-facilitator.constants.js";

/**
 * Fully-normalized settlement parameters, derived from the SDK's x402 v2 envelope
 * by {@link X402FacilitatorService.normalize}. Both verify and settle operate on
 * THIS shape so they can never interpret the same request differently.
 */
export interface NormalizedPayment {
  scheme: SettlementScheme;
  from: string;
  to: string; // FINAL recipient (paymentRequirements.payTo)
  asset: string;
  amount: bigint;
  maxFee: bigint;
  validAfter: bigint;
  validBefore: bigint;
  nonce: string; // raw authorization nonce (direct path nonce, eip-3009 salt fallback)
  salt: string; // eip-3009 preimage; on-chain nonce = keccak256(to, maxFee, salt)
  signature: string;
  // EIP-3009 domain name/version. OPTIONAL: an explicit paymentRequirements.extra
  // name/version wins; when absent the async verify path resolves them from chain
  // (ERC-5267 eip712Domain() → name()/version()) — never silently defaults (#480 item 2).
  tokenName?: string;
  tokenVersion?: string;
}

/**
 * x402 payment facilitator (#130) — optional, opt-in DVT node module.
 *
 * Operates the x402 *facilitator service* the way `relay` (#98) operates the
 * gasless purchase relay: an HTTP service that holds a DEDICATED operator key and
 * submits an on-chain settlement on the payer's behalf. The role was previously
 * homeless — the SDK (`@aastar/x402`) is client-only and the in-repo
 * SuperPaymaster node is `@deprecated`; this module gives it a home on the DVT
 * node so the SDK just repoints its facilitator URL.
 *
 * It is ORTHOGONAL to the BLS signing core: no PackedUserOperation, no
 * AAStarValidator, no BLS aggregation — so it never touches the security-critical
 * 403 owner-auth gate. The payer authorizes via their own EIP-712 signature
 * (X402PaymentAuthorization for xPNTs `direct`, or EIP-3009 ReceiveWithAuthorization
 * for USDC `eip-3009`); the node submits with its operator EOA.
 *
 * Opt-in (X402_FACILITATOR_ENABLED, default off → behavior unchanged). Requires a
 * DEDICATED X402_OPERATOR_PK — a funded EOA that (1) holds ROLE_PAYMASTER_SUPER in
 * the Registry and (2) is in `approvedFacilitators` on each supported xPNTs token.
 * It intentionally does NOT fall back to ETH_PRIVATE_KEY (validator owner) or
 * RELAY_OPERATOR_PK — the public-facing settlement key stays isolated.
 *
 * Off-chain verify is a fast-fail gate (signature, expiry, nonce replay) that
 * mirrors what the contract enforces; the X402Facilitator contract re-verifies
 * everything on-chain and is authoritative.
 */
@Injectable()
export class X402FacilitatorService implements OnApplicationBootstrap {
  private readonly logger = new Logger(X402FacilitatorService.name);

  private readonly enabledByConfig: boolean;
  private readonly operatorPk: string;
  private readonly rpcUrl: string;
  private readonly chainId: number;
  private readonly facilitatorContract: string;
  /** Lower-cased xPNTs assets this operator is provisioned for (settled `direct`). */
  private readonly supportedAssets: string[];
  private readonly feeBPS: number;
  private readonly now: () => number;
  /** Per-asset minimum settle amounts (lower-cased asset → min base units); null = X402_MIN_AMOUNTS malformed → module disabled at bootstrap (fail closed). */
  private readonly minAmountsRaw: string;
  private readonly minAmounts: Map<string, bigint> | null;

  /** Live once bootstrap validates the operator key + RPC; null = disabled. */
  private wallet: ethers.Wallet | null = null;
  private contract: ethers.Contract | null = null;
  private provider: ethers.JsonRpcProvider | null = null;

  /**
   * Cache of chain-resolved EIP-3009 token domain fields, keyed by lower-cased asset
   * (#480 item 2). Entries hold ONLY chain-derived values (explicit request fields
   * are applied on top per verify call, never written here) and expire after
   * TOKEN_DOMAIN_CACHE_TTL_MS (1h, using the injected `now` seam). Bounded at
   * MAX_TOKEN_DOMAIN_CACHE entries — enforced at insert time (after the await too,
   * so concurrent inserts cannot exceed it) by evicting the oldest. Only SUCCESSES
   * are cached — a failure must be retryable (transient RPC error ≠ permanent absence).
   */
  private readonly tokenDomainCache = new Map<
    string,
    { name?: string; version?: string; expiresAt: number }
  >();
  /** Coalesces concurrent chain lookups for the same asset into one RPC round. */
  private readonly tokenDomainInFlight = new Map<
    string,
    Promise<{ ok: true; name?: string; version?: string } | { ok: false; reason: string }>
  >();
  private static readonly MAX_TOKEN_DOMAIN_CACHE = 256;
  private static readonly TOKEN_DOMAIN_CACHE_TTL_MS = 60 * 60 * 1000;
  private static readonly MAX_DOMAIN_FIELD_LENGTH = 128;

  /** Serializes on-chain submissions so concurrent requests can't reuse a nonce. */
  private submitChain: Promise<unknown> = Promise.resolve();

  constructor(
    private readonly config: ConfigService,
    @Optional() capabilityRegistry?: CapabilityRegistry,
    /** Test seam: controls `Date.now()` for expiry windows. */
    @Optional() now?: () => number
  ) {
    this.enabledByConfig = config.get<boolean>("x402FacilitatorEnabled") === true;
    this.operatorPk = config.get<string>("x402OperatorPk") ?? "";
    this.rpcUrl = config.get<string>("x402RpcUrl") ?? config.get<string>("ethRpcUrl") ?? "";
    this.chainId = config.get<number>("x402ChainId") ?? SEPOLIA_DEFAULTS.chainId;
    this.facilitatorContract =
      config.get<string>("x402FacilitatorContract") ?? SEPOLIA_DEFAULTS.facilitatorContract;
    this.supportedAssets = (config.get<string[]>("x402SupportedAssets") ?? []).map(a =>
      a.toLowerCase()
    );
    this.feeBPS = config.get<number>("x402FeeBPS") ?? 200;
    this.minAmountsRaw = config.get<string>("x402MinAmounts") ?? "";
    this.minAmounts = parseMinAmounts(this.minAmountsRaw);
    this.now = now ?? (() => Date.now());

    capabilityRegistry?.register({
      name: "x402-facilitator",
      class: "infra-app",
      description: `x402 payment facilitator (${this.supportedAssets.length} asset(s), feeBPS=${this.feeBPS})`,
      enabled: this.enabledByConfig,
    });
  }

  onApplicationBootstrap(): void {
    if (!this.enabledByConfig) return;
    if (this.minAmounts === null) {
      this.logger.warn(
        `x402: X402_MIN_AMOUNTS has a malformed entry (expected "<assetAddress>:<integer base units>", got "${this.minAmountsRaw}") — disabled`
      );
      return;
    }
    if (!/^0x[0-9a-fA-F]{64}$/.test(this.operatorPk)) {
      this.logger.warn(
        "x402: X402_FACILITATOR_ENABLED=true but X402_OPERATOR_PK missing/invalid " +
          "(must be 32-byte 0x hex, DEDICATED — not the validator owner or relay key) — disabled"
      );
      return;
    }
    if (!this.rpcUrl) {
      this.logger.warn(
        "x402: X402_FACILITATOR_ENABLED=true but no RPC URL (X402_RPC_URL/ETH_RPC_URL) — disabled"
      );
      return;
    }
    if (!ethers.isAddress(this.facilitatorContract)) {
      this.logger.warn("x402: X402_FACILITATOR_CONTRACT is not a valid address — disabled");
      return;
    }
    this.provider = new ethers.JsonRpcProvider(this.rpcUrl, this.chainId);
    this.wallet = new ethers.Wallet(this.operatorPk, this.provider);
    this.contract = new ethers.Contract(
      this.facilitatorContract,
      X402_FACILITATOR_ABI,
      this.wallet
    );
    this.logger.log(
      `x402 facilitator ENABLED — operator=${this.wallet.address} chainId=${this.chainId} ` +
        `contract=${this.facilitatorContract} feeBPS=${this.feeBPS} ` +
        `assets(direct)=[${this.supportedAssets.join(", ")}]`
    );
  }

  /** True once the operator wallet + contract are live. */
  isEnabled(): boolean {
    return this.wallet !== null && this.contract !== null;
  }

  /** Operator address for discovery/health, or null when disabled. */
  operatorAddress(): string | null {
    return this.wallet?.address ?? null;
  }

  /** CAIP-2 network id this node settles on (e.g. "eip155:11155111"). */
  networkId(): string {
    return toNetworkId(this.chainId);
  }

  /**
   * GET /x402/supported — advertise settleable kinds for client/gossip discovery.
   * Carries the SuperPaymaster-specific bits (supported assets, fee, contract,
   * settlement schemes) in `extra`, the schema this module owns (docs/x402-facilitator.md).
   */
  supported(): {
    kinds: Array<{ x402Version: number; scheme: string; network: string; extra: unknown }>;
    extensions: string[];
  } {
    return {
      kinds: [
        {
          x402Version: 2,
          scheme: "exact",
          network: toNetworkId(this.chainId),
          extra: {
            settlementSchemes: ["direct", "eip-3009"],
            assets: this.supportedAssets,
            feeBPS: this.feeBPS,
            facilitatorContract: this.facilitatorContract,
            operator: this.operatorAddress(),
            // Advertised only when X402_MIN_AMOUNTS is configured (#480 item 5).
            ...(this.minAmounts !== null && this.minAmounts.size > 0
              ? {
                  minAmounts: Object.fromEntries(
                    [...this.minAmounts.entries()].map(([asset, min]) => [asset, min.toString()])
                  ),
                }
              : {}),
          },
        },
      ],
      extensions: [],
    };
  }

  /**
   * Resolve the on-chain settlement scheme. An explicit `extra.settlement` wins
   * (and is run through the shared guard by the caller); otherwise an asset in the
   * operator's provisioned xPNTs set settles `direct`, everything else `eip-3009`.
   */
  resolveScheme(asset: string, extraSettlement?: unknown): string {
    if (typeof extraSettlement === "string" && extraSettlement.length > 0) return extraSettlement;
    return this.supportedAssets.includes(asset.toLowerCase()) ? "direct" : "eip-3009";
  }

  /**
   * Parse the SDK x402 v2 envelope into a {@link NormalizedPayment}. Pure (no
   * network). Returns a `{ reason }` on any structural problem so verify/settle
   * fail identically. Both endpoints MUST funnel through this — it is the single
   * source of the values handed to ethers + the contract.
   */
  normalize(
    dto: FacilitatorRequestDto
  ): { ok: true; payment: NormalizedPayment } | { ok: false; reason: string } {
    const pp = dto?.paymentPayload as Record<string, unknown> | undefined;
    const pr = dto?.paymentRequirements as Record<string, unknown> | undefined;
    if (!pp || !pr) return { ok: false, reason: "missing paymentPayload or paymentRequirements" };

    // Reject non-v2 envelopes explicitly: a different protocol version whose field
    // shape happens to overlap must not be silently processed as v2. Both the top
    // level and the embedded paymentPayload carry x402Version per the SDK contract.
    for (const [v, where] of [
      [dto.x402Version, "request"],
      [pp.x402Version, "paymentPayload"],
    ] as const) {
      if (v !== undefined && v !== 2) {
        return {
          ok: false,
          reason: `unsupported x402Version in ${where}: ${String(v)} (expected 2)`,
        };
      }
    }

    const inner = pp.payload as Record<string, unknown> | undefined;
    const auth = inner?.authorization as Record<string, unknown> | undefined;
    if (!inner || !auth)
      return { ok: false, reason: "missing paymentPayload.payload.authorization" };

    const extra = (pr.extra as Record<string, unknown> | undefined) ?? {};

    // x402 v2 pricing scheme: the SDK only produces "exact". Reject "upto"/unknown.
    const pricingScheme = pr.scheme;
    if (pricingScheme !== undefined && pricingScheme !== "exact") {
      return {
        ok: false,
        reason: `unsupported x402 scheme: ${String(pricingScheme)} (expected "exact")`,
      };
    }

    // Network must match this node's chain (when supplied).
    if (pr.network !== undefined && pr.network !== toNetworkId(this.chainId)) {
      return { ok: false, reason: `network ${String(pr.network)} != ${toNetworkId(this.chainId)}` };
    }

    const from = auth.from;
    const to = pr.payTo ?? auth.to; // final recipient
    const asset = pr.asset;
    const amountStr = (pr.amount ?? auth.value) as unknown;
    const signature = inner.signature;
    const nonce = auth.nonce;
    const validAfterStr = (auth.validAfter ?? "0") as unknown;
    const validBeforeStr = auth.validBefore;

    for (const [v, name] of [
      [from, "from"],
      [to, "to"],
      [asset, "asset"],
    ] as const) {
      if (typeof v !== "string" || !ethers.isAddress(v)) {
        return { ok: false, reason: `invalid ${name}: not an address` };
      }
    }
    if (typeof nonce !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(nonce)) {
      return { ok: false, reason: "invalid nonce: must be 0x + 64 hex chars" };
    }
    if (typeof signature !== "string" || !ethers.isHexString(signature) || signature.length < 4) {
      return { ok: false, reason: "invalid signature: must be a hex string" };
    }
    if (typeof amountStr !== "string" || !/^\d+$/.test(amountStr)) {
      return { ok: false, reason: "invalid amount: must be a non-negative integer string" };
    }
    if (typeof validBeforeStr !== "string" || !/^\d+$/.test(validBeforeStr)) {
      return { ok: false, reason: "invalid validBefore: must be a non-negative integer string" };
    }
    if (typeof validAfterStr !== "string" || !/^\d+$/.test(validAfterStr)) {
      return { ok: false, reason: "invalid validAfter: must be a non-negative integer string" };
    }

    const amount = BigInt(amountStr);
    const maxFeeRaw = extra.maxFee;
    let maxFee: bigint;
    try {
      maxFee = maxFeeRaw === undefined ? amount : BigInt(maxFeeRaw as string | number);
    } catch {
      return { ok: false, reason: "invalid extra.maxFee" };
    }

    // salt is OPTIONAL and falls back to the authorization nonce when ABSENT. But a
    // PRESENT-yet-malformed salt is a client encoding bug, not a fallback case:
    // reject it loudly rather than silently settling against a different nonce than
    // the client believes it signed.
    const saltRaw = extra.salt;
    let salt: string;
    if (saltRaw === undefined) {
      salt = nonce;
    } else if (typeof saltRaw === "string" && /^0x[0-9a-fA-F]{64}$/.test(saltRaw)) {
      salt = saltRaw;
    } else {
      return { ok: false, reason: "invalid extra.salt: must be 0x + 64 hex chars" };
    }

    const scheme = this.resolveScheme(asset as string, extra.settlement);
    const schemeReason = rejectUnsupportedScheme(scheme);
    if (schemeReason) return { ok: false, reason: schemeReason };

    // Opt-in per-asset minimum settle amount (X402_MIN_AMOUNTS, #480 item 5). Enforced
    // HERE so verify and settle reject identically; address compare is case-insensitive.
    const assetChecksum = ethers.getAddress(asset as string);
    const minAmount = this.minAmounts?.get(assetChecksum.toLowerCase());
    if (minAmount !== undefined && amount < minAmount) {
      return {
        ok: false,
        reason: `amount ${amount} below minimum ${minAmount} for asset ${assetChecksum}`,
      };
    }

    return {
      ok: true,
      payment: {
        scheme: scheme as SettlementScheme,
        from: ethers.getAddress(from as string),
        to: ethers.getAddress(to as string),
        asset: assetChecksum,
        amount,
        maxFee,
        validAfter: BigInt(validAfterStr),
        validBefore: BigInt(validBeforeStr),
        nonce,
        salt,
        signature,
        // Explicit NON-EMPTY extra.name/extra.version win ("" counts as absent); when
        // either is absent the async verify path resolves it from chain (#480 item 2).
        tokenName: typeof extra.name === "string" && extra.name.length > 0 ? extra.name : undefined,
        tokenVersion:
          typeof extra.version === "string" && extra.version.length > 0 ? extra.version : undefined,
      },
    };
  }

  /** On-chain effective nonce, identical to how the contract derives it per scheme. */
  effectiveNonce(p: NormalizedPayment): string {
    return p.scheme === "direct" ? p.nonce : computeEip3009Nonce(p.to, p.maxFee, p.salt);
  }

  /**
   * Off-chain signature + expiry check (no replay read). Pure w.r.t. the chain
   * except for the optional ERC-1271 fallback (smart-account / passkey signatures),
   * which needs a provider — EOA recovery alone is provider-free and unit-tested.
   */
  async verifySignatureOffChain(p: NormalizedPayment): Promise<VerifyResult> {
    const nowSec = BigInt(Math.floor(this.now() / 1000));
    if (p.amount === 0n) return { ok: false, reason: "Zero amount" };

    if (p.scheme === "direct") {
      if (nowSec > p.validBefore)
        return { ok: false, reason: "Authorization expired (validBefore)" };
      const domain = getX402FacilitatorDomain(this.chainId, this.facilitatorContract);
      const value = {
        from: p.from,
        to: p.to,
        asset: p.asset,
        amount: p.amount,
        maxFee: p.maxFee,
        validBefore: p.validBefore,
        nonce: p.nonce,
      };
      return this.recoverOrErc1271(domain, X402_AUTH_TYPES, value, p.signature, p.from);
    }

    // eip-3009: token-domain ReceiveWithAuthorization, recipient = the facilitator
    // contract (it pulls funds in, then forwards to the final `to`).
    if (p.validAfter > 0n && nowSec < p.validAfter) {
      return { ok: false, reason: "Payment not yet valid (validAfter)" };
    }
    if (nowSec >= p.validBefore) return { ok: false, reason: "Payment expired (validBefore)" };
    // Chain-correct token domain (#480 item 2): an explicit non-empty extra.name/
    // extra.version wins; for each MISSING field the domain is resolved from chain
    // (cached per asset) — never silently defaulted to "USDC"/"2" (wrong e.g. for
    // OP Mainnet USDC "USD Coin"). Only the missing fields are fetched from chain.
    let tokenName = p.tokenName;
    let tokenVersion = p.tokenVersion;
    const needName = tokenName === undefined;
    const needVersion = tokenVersion === undefined;
    if (needName || needVersion) {
      const resolved = await this.resolveTokenDomain(
        p.asset,
        needName,
        needVersion,
        p.tokenName,
        p.tokenVersion
      );
      if (!resolved.ok) return { ok: false, reason: resolved.reason };
      if (needName) tokenName = resolved.name;
      if (needVersion) tokenVersion = resolved.version;
    }
    if (tokenName === undefined || tokenVersion === undefined) {
      return {
        ok: false,
        reason: `cannot resolve EIP-712 domain for ${p.asset}: supply extra.name/extra.version`,
      };
    }
    const domain = getEip3009TokenDomain(tokenName, tokenVersion, this.chainId, p.asset);
    const value = {
      from: p.from,
      to: this.facilitatorContract,
      value: p.amount,
      validAfter: p.validAfter,
      validBefore: p.validBefore,
      nonce: this.effectiveNonce(p),
    };
    return this.recoverOrErc1271(domain, RECEIVE_WITH_AUTH_TYPES, value, p.signature, p.from);
  }

  /**
   * Resolve the EIP-3009 token's EIP-712 domain fields from chain for the fields the
   * request did NOT supply (#480 item 2). `needName`/`needVersion` select which fields
   * are missing — only those are fetched from chain. `suppliedName`/`suppliedVersion`
   * (the explicit request values) are used only to build the DOMAIN_SEPARATOR candidate
   * in the legacy path; they are never cached.
   *
   * Order: ERC-5267 `eip712Domain()` first, validated as ONE unit (never mixed with
   * name()/version()); on revert fall back to `name()`/`version()` for the missing
   * fields only, cross-checked against `DOMAIN_SEPARATOR()` when the token exposes it.
   * A successful eip712Domain() that fails validation is a REJECT, not a fallback.
   */
  private async resolveTokenDomain(
    asset: string,
    needName: boolean,
    needVersion: boolean,
    suppliedName?: string,
    suppliedVersion?: string
  ): Promise<{ ok: true; name?: string; version?: string } | { ok: false; reason: string }> {
    const key = asset.toLowerCase();
    const hit = this.readTokenDomainCache(key, needName, needVersion);
    if (hit) return hit;

    let pending = this.tokenDomainInFlight.get(key);
    if (!pending) {
      pending = this.fetchTokenDomain(asset, needName, needVersion, suppliedName, suppliedVersion);
      this.tokenDomainInFlight.set(key, pending);
      try {
        const r = await pending;
        if (r.ok) this.mergeTokenDomainCache(key, r);
        return r;
      } finally {
        this.tokenDomainInFlight.delete(key);
      }
    }
    // Concurrent lookup for the same asset: share the in-flight RPC round.
    const shared = await pending;
    const sharedName = shared.ok ? shared.name : undefined;
    const sharedVersion = shared.ok ? shared.version : undefined;
    if (shared.ok) {
      this.mergeTokenDomainCache(key, shared);
      const hit2 = this.readTokenDomainCache(key, needName, needVersion);
      if (hit2) return hit2;
    }
    // The shared round did not cover (or failed for) the fields we need — resolve just
    // those now (failures are never cached, so this is a retry, not a replay).
    const r = await this.fetchTokenDomain(
      asset,
      needName && sharedName === undefined,
      needVersion && sharedVersion === undefined,
      suppliedName,
      suppliedVersion
    );
    if (r.ok) this.mergeTokenDomainCache(key, r);
    return r;
  }

  /** Fresh (unexpired) cache entry satisfying the needed fields, or undefined. */
  private readTokenDomainCache(
    key: string,
    needName: boolean,
    needVersion: boolean
  ): { ok: true; name?: string; version?: string } | undefined {
    const entry = this.tokenDomainCache.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= this.now()) {
      this.tokenDomainCache.delete(key);
      return undefined;
    }
    if (needName && entry.name === undefined) return undefined;
    if (needVersion && entry.version === undefined) return undefined;
    return {
      ok: true,
      ...(needName ? { name: entry.name } : {}),
      ...(needVersion ? { version: entry.version } : {}),
    };
  }

  /** Insert/merge a chain-derived result; enforce the MAX bound at insert time. */
  private mergeTokenDomainCache(key: string, r: { name?: string; version?: string }): void {
    const prev = this.tokenDomainCache.get(key);
    const entry = {
      name: r.name ?? prev?.name,
      version: r.version ?? prev?.version,
      expiresAt: this.now() + X402FacilitatorService.TOKEN_DOMAIN_CACHE_TTL_MS,
    };
    if (!this.tokenDomainCache.has(key)) {
      while (this.tokenDomainCache.size >= X402FacilitatorService.MAX_TOKEN_DOMAIN_CACHE) {
        const oldest = this.tokenDomainCache.keys().next().value;
        if (oldest === undefined) break;
        this.tokenDomainCache.delete(oldest);
      }
    }
    this.tokenDomainCache.set(key, entry);
  }

  /**
   * Validate an ERC-5267 `eip712Domain()` result as ONE unit (#480 review A.3):
   * the `fields` bitmap is decoded (bit0 name, bit1 version, bit2 chainId,
   * bit3 verifyingContract, bit4 salt) and anything outside the EIP-3009 shape this
   * facilitator settles with is a REJECT (never a fallback to name()/version()).
   * A declared field is used as-is, but name/version must still be non-empty and
   * ≤ 128 chars for us.
   */
  private validateEip5267Domain(
    asset: string,
    raw: unknown
  ): { ok: true; name: string; version: string } | { ok: false; reason: string } {
    const reject = (why: string) => ({
      ok: false as const,
      reason: `unsupported EIP-712 domain for ${asset}: ${why}`,
    });
    const d = raw as {
      fields: unknown;
      name: unknown;
      version: unknown;
      chainId: unknown;
      verifyingContract: unknown;
      extensions: unknown;
    };
    const fields = Number(d.fields) & 0xff;
    const has = (bit: number) => (fields & bit) !== 0;
    if (has(0x10)) return reject("salt field is set");
    const extensions = Array.isArray(d.extensions) ? d.extensions : [];
    if (extensions.length > 0) return reject("extensions are present");
    // EIP-3009 domains here must be name+version+chainId+verifyingContract.
    if (!has(0x01)) return reject("name field is not declared");
    if (!has(0x02)) return reject("version field is not declared");
    if (!has(0x04)) return reject("chainId field is not declared");
    if (!has(0x08)) return reject("verifyingContract field is not declared");
    if (Number(d.chainId) !== this.chainId)
      return reject(`chainId ${d.chainId} != this node's chainId ${this.chainId}`);
    if (String(d.verifyingContract).toLowerCase() !== asset.toLowerCase())
      return reject(`verifyingContract ${d.verifyingContract} != asset ${asset}`);
    if (typeof d.name !== "string" || d.name.length === 0) return reject("empty name");
    if (typeof d.version !== "string" || d.version.length === 0) return reject("empty version");
    if (
      d.name.length > X402FacilitatorService.MAX_DOMAIN_FIELD_LENGTH ||
      d.version.length > X402FacilitatorService.MAX_DOMAIN_FIELD_LENGTH
    )
      return reject("name/version longer than 128 characters");
    return { ok: true, name: d.name, version: d.version };
  }

  /** One chain-resolution round for the (subset of) fields still missing. */
  private async fetchTokenDomain(
    asset: string,
    needName: boolean,
    needVersion: boolean,
    suppliedName?: string,
    suppliedVersion?: string
  ): Promise<{ ok: true; name?: string; version?: string } | { ok: false; reason: string }> {
    const fail = `cannot resolve EIP-712 domain for ${asset}: supply extra.name/extra.version`;
    if (!this.provider) return { ok: false, reason: fail };
    const token = new ethers.Contract(asset, TOKEN_DOMAIN_ABI, this.provider);

    // --- ERC-5267 path: eip712Domain() as ONE unit (never mixed with name()/version()).
    let raw: unknown;
    try {
      raw = await token.eip712Domain();
    } catch {
      raw = undefined; // reverting / not implemented → legacy path below
    }
    if (raw !== undefined) {
      return this.validateEip5267Domain(asset, raw);
    }

    // --- Legacy path: name()/version() for the MISSING fields only.
    let name: string | undefined;
    let version: string | undefined;
    try {
      const reads: Promise<void>[] = [];
      if (needName)
        reads.push(
          token.name().then((n: unknown) => {
            name = n as string;
          })
        );
      if (needVersion)
        reads.push(
          token.version().then((v: unknown) => {
            version = v as string;
          })
        );
      await Promise.all(reads);
    } catch {
      return { ok: false, reason: fail };
    }
    for (const [label, v] of [
      ["name", name],
      ["version", version],
    ] as const) {
      if (v !== undefined) {
        if (typeof v !== "string" || v.length === 0)
          return {
            ok: false,
            reason: `cannot resolve EIP-712 domain for ${asset}: empty ${label}`,
          };
        if (v.length > X402FacilitatorService.MAX_DOMAIN_FIELD_LENGTH)
          return {
            ok: false,
            reason: `cannot resolve EIP-712 domain for ${asset}: ${label} longer than 128 characters`,
          };
      }
    }
    // Cross-check the candidate domain against the token's DOMAIN_SEPARATOR() when it
    // exposes one; mismatch → reject. Not available (reverts) → accept the candidate.
    const candidate: ethers.TypedDataDomain = {
      name: (name ?? suppliedName) as string,
      version: (version ?? suppliedVersion) as string,
      chainId: this.chainId,
      verifyingContract: asset,
    };
    try {
      const sep: string = await token.DOMAIN_SEPARATOR();
      if (typeof sep === "string" && /^0x[0-9a-fA-F]{64}$/.test(sep)) {
        const expected = ethers.TypedDataEncoder.hashDomain(candidate);
        if (sep.toLowerCase() !== expected.toLowerCase()) {
          return {
            ok: false,
            reason: `cannot resolve EIP-712 domain for ${asset}: DOMAIN_SEPARATOR mismatch (token ${sep}, candidate ${expected})`,
          };
        }
      }
    } catch {
      // DOMAIN_SEPARATOR() not available → accept the candidate
    }
    return {
      ok: true,
      ...(name !== undefined ? { name } : {}),
      ...(version !== undefined ? { version } : {}),
    };
  }

  /**
   * Recover an EIP-712 signature to the expected EOA; on mismatch, fall back to an
   * on-chain ERC-1271 `isValidSignature` check (AirAccount passkey / smart accounts),
   * matching the contract's SignatureCheckerLib which accepts both.
   */
  private async recoverOrErc1271(
    domain: ethers.TypedDataDomain,
    types: Record<string, ReadonlyArray<ethers.TypedDataField>>,
    value: Record<string, unknown>,
    signature: string,
    expected: string
  ): Promise<VerifyResult> {
    try {
      const recovered = ethers.verifyTypedData(
        domain,
        types as Record<string, Array<ethers.TypedDataField>>,
        value,
        signature
      );
      if (recovered.toLowerCase() === expected.toLowerCase()) return { ok: true, payer: expected };
    } catch {
      // fall through to ERC-1271
    }

    if (this.provider) {
      try {
        const digest = ethers.TypedDataEncoder.hash(
          domain,
          types as Record<string, Array<ethers.TypedDataField>>,
          value
        );
        const account = new ethers.Contract(expected, ERC1271_ABI, this.provider);
        const magic: string = await account.isValidSignature(digest, signature);
        if (magic === ERC1271_MAGIC_VALUE) return { ok: true, payer: expected };
      } catch {
        // not a smart account / no code / reverted → invalid
      }
    }
    return {
      ok: false,
      reason: "Invalid signature (EOA recovery failed; not a valid ERC-1271 signer)",
    };
  }

  /**
   * POST /x402/verify — full off-chain verification: structural normalize → scheme
   * guard → signature/expiry → on-chain nonce-replay read. Never throws; returns a
   * discriminated result the controller maps to the SDK VerifyResponse.
   */
  async verify(dto: FacilitatorRequestDto): Promise<VerifyResult> {
    if (!this.isEnabled())
      return { ok: false, reason: "x402 facilitator not enabled on this node" };

    const norm = this.normalize(dto);
    if (!norm.ok) return { ok: false, reason: norm.reason };
    const p = norm.payment;

    // Nonce replay: the contract records the (asset, from, nonce) triple key; the
    // raw-nonce slot is only the legacy pre-v5.4 path. Mirror BOTH lookups against
    // the EFFECTIVE nonce so we reject exactly when the contract would revert.
    const eff = this.effectiveNonce(p);
    try {
      const key = computeX402NonceKey(p.asset, p.from, eff);
      const [keyUsed, legacyUsed] = await Promise.all([
        this.contract!.x402SettlementNonces(key) as Promise<boolean>,
        this.contract!.x402SettlementNonces(eff) as Promise<boolean>,
      ]);
      if (keyUsed || legacyUsed) return { ok: false, reason: "Nonce already used" };
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      return { ok: false, reason: `nonce replay check failed: ${msg}` };
    }

    return this.verifySignatureOffChain(p);
  }

  /**
   * Build the ordered contract call for a normalized payment. Pure — the SOLE
   * source of the on-chain args, so a unit test can lock arg order against the
   * X402Facilitator ABI without an RPC harness. A transposed arg reverts on-chain.
   */
  buildSettleCall(p: NormalizedPayment): { method: string; args: unknown[] } {
    if (p.scheme === "direct") {
      // settleX402PaymentDirect(from, to, asset, amount, maxFee, validBefore, nonce, signature)
      return {
        method: "settleX402PaymentDirect",
        args: [p.from, p.to, p.asset, p.amount, p.maxFee, p.validBefore, p.nonce, p.signature],
      };
    }
    // settleX402Payment(from, to, asset, amount, maxFee, validAfter, validBefore, salt, signature)
    return {
      method: "settleX402Payment",
      args: [
        p.from,
        p.to,
        p.asset,
        p.amount,
        p.maxFee,
        p.validAfter,
        p.validBefore,
        p.salt,
        p.signature,
      ],
    };
  }

  /**
   * POST /x402/settle — submit the on-chain settlement. Re-normalizes (never trusts
   * a prior verify) and serializes submissions so concurrent requests on the single
   * operator EOA can't collide on a nonce. Never throws; returns a discriminated result.
   */
  async settle(dto: FacilitatorRequestDto): Promise<SettleResult> {
    if (!this.isEnabled())
      return { ok: false, reason: "x402 facilitator not enabled on this node" };

    const norm = this.normalize(dto);
    if (!norm.ok) return { ok: false, reason: norm.reason };
    const p = norm.payment;

    const run = this.submitChain.then(
      () => this.sendSettle(p),
      () => this.sendSettle(p)
    );
    this.submitChain = run.catch(() => {});
    return run;
  }

  private async sendSettle(p: NormalizedPayment): Promise<SettleResult> {
    try {
      const { method, args } = this.buildSettleCall(p);
      const fees = await bumpedFees(this.wallet!.provider!);
      const tx: ethers.TransactionResponse = await this.contract!.getFunction(method)(
        ...args,
        fees
      );
      this.logger.log(`x402 settle (${p.scheme}) submitted ${p.amount} ${p.asset} → ${tx.hash}`);
      const receipt = await tx.wait(1);
      if (!receipt || receipt.status !== 1) {
        return { ok: false, reason: `settlement reverted (tx ${tx.hash})` };
      }
      // Prove the settlement happened: the mined receipt must contain an
      // X402PaymentSettled event FROM the facilitator contract whose
      // from/to/asset/amount/nonce match the normalized payment (to = payTo,
      // nonce = effectiveNonce). A status-1 receipt without it is a failure (#480 review B).
      const effNonce = this.effectiveNonce(p);
      const iface = new ethers.Interface(X402_FACILITATOR_ABI);
      let settled = false;
      for (const log of receipt.logs) {
        if (log.address.toLowerCase() !== this.facilitatorContract.toLowerCase()) continue;
        let parsed: ethers.LogDescription | null;
        try {
          parsed = iface.parseLog({ topics: [...log.topics], data: log.data });
        } catch {
          continue;
        }
        if (!parsed || parsed.name !== "X402PaymentSettled") continue;
        const a = parsed.args;
        if (
          (a.from as string).toLowerCase() === p.from.toLowerCase() &&
          (a.to as string).toLowerCase() === p.to.toLowerCase() &&
          (a.asset as string).toLowerCase() === p.asset.toLowerCase() &&
          BigInt(a.amount as bigint) === p.amount &&
          (a.nonce as string).toLowerCase() === effNonce.toLowerCase()
        ) {
          settled = true;
          break;
        }
      }
      if (!settled) {
        return {
          ok: false,
          reason: `settlement tx ${tx.hash} mined but no matching X402PaymentSettled event`,
        };
      }
      // settlementId mirrors the contract's keccak256(from,to,asset,amount,effectiveNonce)
      // (#480 item 4); computed off-chain from the same normalized values — no extra RPC.
      const settlementId = computeSettlementId(p.from, p.to, p.asset, p.amount, effNonce);
      return { ok: true, txHash: tx.hash, payer: p.from, settlementId };
    } catch (e: unknown) {
      const msg =
        (e as { shortMessage?: string })?.shortMessage ??
        (e instanceof Error ? e.message : String(e));
      this.logger.error(`x402 settle failed: ${msg}`);
      return { ok: false, reason: msg };
    }
  }
}
