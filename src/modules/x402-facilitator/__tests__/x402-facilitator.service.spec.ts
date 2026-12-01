import { jest } from "@jest/globals";
import { ethers } from "ethers";
import { Logger } from "@nestjs/common";
import { X402FacilitatorService } from "../x402-facilitator.service.js";
import {
  X402_AUTH_TYPES,
  RECEIVE_WITH_AUTH_TYPES,
  X402_FACILITATOR_ABI,
  getX402FacilitatorDomain,
  getEip3009TokenDomain,
  computeEip3009Nonce,
  computeSettlementId,
  parseMinAmounts,
  rejectUnsupportedScheme,
} from "../x402-facilitator.constants.js";

const CHAIN_ID = 11155111;
const FACILITATOR = ethers.getAddress("0x" + "fe".repeat(20));
const APNTS = ethers.getAddress("0x" + "a1".repeat(20)); // a supported xPNTs (direct)
const USDC = ethers.getAddress("0x" + "11".repeat(20)); // not supported → eip-3009
const PAY_TO = ethers.getAddress("0x" + "44".repeat(20));
const NONCE = "0x" + "55".repeat(32);

// TEST-ONLY deterministic keys (all-0x11 / all-0x22). They never hold funds —
// they exist only to produce reproducible signatures in these unit tests.
const payer = new ethers.Wallet("0x" + "11".repeat(32));
const stranger = new ethers.Wallet("0x" + "22".repeat(32));

const NOW_MS = 1_000_000_000_000; // nowSec = 1e9
const NOW_SEC = 1_000_000_000;
const FUTURE = NOW_SEC + 3600;

const BASE_CONFIG: Record<string, unknown> = {
  x402FacilitatorEnabled: false, // pure-method tests don't need a live wallet
  x402ChainId: CHAIN_ID,
  x402FacilitatorContract: FACILITATOR,
  x402SupportedAssets: [APNTS.toLowerCase()],
  x402FeeBPS: 200,
};

function makeConfig(overrides: Record<string, unknown> = {}) {
  const cfg = { ...BASE_CONFIG, ...overrides };
  return { get: (k: string) => cfg[k] } as any;
}

function makeRegistry() {
  const registered: Array<{ name: string; enabled: boolean }> = [];
  return { registered, register: (cap: any) => registered.push(cap) } as any;
}

function makeService(configOverrides: Record<string, unknown> = {}) {
  return new X402FacilitatorService(makeConfig(configOverrides), makeRegistry(), () => NOW_MS);
}

/** Build the SDK x402 v2 envelope for a direct (xPNTs) payment, signed by `signer`. */
async function directEnvelope(
  signer: ethers.Wallet = payer,
  overrides: { amount?: bigint; maxFee?: bigint; nonce?: string; validBefore?: number } = {}
) {
  const amount = overrides.amount ?? 1_000_000n;
  const maxFee = overrides.maxFee ?? amount;
  const nonce = overrides.nonce ?? NONCE;
  const validBefore = overrides.validBefore ?? FUTURE;
  const domain = getX402FacilitatorDomain(CHAIN_ID, FACILITATOR);
  const message = {
    from: payer.address,
    to: PAY_TO,
    asset: APNTS,
    amount,
    maxFee,
    validBefore: BigInt(validBefore),
    nonce,
  };
  const signature = await signer.signTypedData(domain, X402_AUTH_TYPES as any, message);
  return {
    x402Version: 2,
    paymentPayload: {
      x402Version: 2,
      payload: {
        signature,
        authorization: {
          from: payer.address,
          to: PAY_TO,
          value: amount.toString(),
          validAfter: "0",
          validBefore: validBefore.toString(),
          nonce,
        },
      },
    },
    paymentRequirements: {
      scheme: "exact",
      network: `eip155:${CHAIN_ID}`,
      asset: APNTS,
      amount: amount.toString(),
      payTo: PAY_TO,
      maxTimeoutSeconds: 3600,
      extra: { settlement: "direct", maxFee: maxFee.toString() },
    },
  };
}

/** Build the SDK envelope for an EIP-3009 (USDC) payment, signed over the derived nonce. */
async function eip3009Envelope(
  signer: ethers.Wallet = payer,
  overrides: {
    amount?: bigint;
    maxFee?: bigint;
    salt?: string;
    validBefore?: number;
    validAfter?: number;
  } = {}
) {
  const amount = overrides.amount ?? 2_000_000n;
  const maxFee = overrides.maxFee ?? amount;
  const salt = overrides.salt ?? NONCE;
  const validBefore = overrides.validBefore ?? FUTURE;
  const validAfter = overrides.validAfter ?? 0;
  const effectiveNonce = computeEip3009Nonce(PAY_TO, maxFee, salt);
  const domain = getEip3009TokenDomain("USDC", "2", CHAIN_ID, USDC);
  const message = {
    from: payer.address,
    to: FACILITATOR, // EIP-3009 recipient is the facilitator contract
    value: amount,
    validAfter: BigInt(validAfter),
    validBefore: BigInt(validBefore),
    nonce: effectiveNonce,
  };
  const signature = await signer.signTypedData(domain, RECEIVE_WITH_AUTH_TYPES as any, message);
  return {
    x402Version: 2,
    paymentPayload: {
      x402Version: 2,
      payload: {
        signature,
        authorization: {
          from: payer.address,
          to: PAY_TO,
          value: amount.toString(),
          validAfter: validAfter.toString(),
          validBefore: validBefore.toString(),
          nonce: salt,
        },
      },
    },
    paymentRequirements: {
      scheme: "exact",
      network: `eip155:${CHAIN_ID}`,
      asset: USDC,
      amount: amount.toString(),
      payTo: PAY_TO,
      maxTimeoutSeconds: 3600,
      extra: {
        settlement: "eip-3009",
        maxFee: maxFee.toString(),
        salt,
        name: "USDC",
        version: "2",
      },
    },
  };
}

describe("X402FacilitatorService", () => {
  describe("capability registration", () => {
    it("registers x402-facilitator reflecting the enabled flag", () => {
      const reg = makeRegistry();
      new X402FacilitatorService(makeConfig({ x402FacilitatorEnabled: true }), reg, () => NOW_MS);
      expect(reg.registered).toHaveLength(1);
      expect(reg.registered[0]).toMatchObject({ name: "x402-facilitator", enabled: true });
    });
  });

  describe("resolveScheme", () => {
    const svc = makeService();
    it("settles a provisioned xPNTs asset via direct", () => {
      expect(svc.resolveScheme(APNTS)).toBe("direct");
      expect(svc.resolveScheme(APNTS.toLowerCase())).toBe("direct");
    });
    it("settles an unknown asset via eip-3009", () => {
      expect(svc.resolveScheme(USDC)).toBe("eip-3009");
    });
    it("honors an explicit extra.settlement override", () => {
      expect(svc.resolveScheme(USDC, "direct")).toBe("direct");
    });
  });

  describe("rejectUnsupportedScheme (shared guard)", () => {
    it("accepts direct + eip-3009, rejects permit2/unknown", () => {
      expect(rejectUnsupportedScheme("direct")).toBeNull();
      expect(rejectUnsupportedScheme("eip-3009")).toBeNull();
      expect(rejectUnsupportedScheme("permit2")).toMatch(/Unsupported/);
      expect(rejectUnsupportedScheme("bogus")).toMatch(/Unsupported/);
    });
  });

  describe("normalize", () => {
    const svc = makeService();

    it("normalizes a direct envelope", async () => {
      const dto = await directEnvelope();
      const r = svc.normalize(dto as any);
      expect(r.ok).toBe(true);
      if (!r.ok) return;
      expect(r.payment).toMatchObject({
        scheme: "direct",
        from: payer.address,
        to: PAY_TO,
        asset: APNTS,
        amount: 1_000_000n,
        maxFee: 1_000_000n,
        nonce: NONCE,
      });
    });

    it("auto-detects eip-3009 when extra.settlement is absent (asset not provisioned)", async () => {
      const dto = await eip3009Envelope();
      delete (dto.paymentRequirements.extra as any).settlement;
      const r = svc.normalize(dto as any);
      expect(r.ok).toBe(true);
      if (!r.ok) return;
      expect(r.payment.scheme).toBe("eip-3009");
    });

    it("rejects a permit2 settlement via the shared guard", async () => {
      const dto = await directEnvelope();
      (dto.paymentRequirements.extra as any).settlement = "permit2";
      const r = svc.normalize(dto as any);
      expect(r.ok).toBe(false);
      if (r.ok) return;
      expect(r.reason).toMatch(/Unsupported settlement scheme/);
    });

    it("rejects a network mismatch", async () => {
      const dto = await directEnvelope();
      dto.paymentRequirements.network = "eip155:1";
      const r = svc.normalize(dto as any);
      expect(r.ok).toBe(false);
    });

    it("rejects a non-exact x402 pricing scheme", async () => {
      const dto = await directEnvelope();
      dto.paymentRequirements.scheme = "upto";
      const r = svc.normalize(dto as any);
      expect(r.ok).toBe(false);
    });

    it("rejects a malformed nonce / address / amount", async () => {
      const bad1 = await directEnvelope();
      (bad1.paymentPayload.payload.authorization as any).nonce = "0xdeadbeef";
      expect(svc.normalize(bad1 as any).ok).toBe(false);

      const bad2 = await directEnvelope();
      bad2.paymentRequirements.asset = "not-an-address";
      expect(svc.normalize(bad2 as any).ok).toBe(false);

      const bad3 = await directEnvelope();
      bad3.paymentRequirements.amount = "12.5";
      expect(svc.normalize(bad3 as any).ok).toBe(false);
    });

    it("rejects a missing paymentPayload", () => {
      expect(svc.normalize({ paymentRequirements: {} } as any).ok).toBe(false);
    });

    it("rejects a non-v2 x402Version (top level or embedded)", async () => {
      const bad1 = await directEnvelope();
      bad1.x402Version = 1;
      expect(svc.normalize(bad1 as any).ok).toBe(false);

      const bad2 = await directEnvelope();
      (bad2.paymentPayload as any).x402Version = 3;
      expect(svc.normalize(bad2 as any).ok).toBe(false);
    });

    it("rejects a present-but-malformed extra.salt instead of silently falling back", async () => {
      const dto = await eip3009Envelope();
      (dto.paymentRequirements.extra as any).salt = "0xnothex";
      const r = svc.normalize(dto as any);
      expect(r.ok).toBe(false);
      if (r.ok) return;
      expect(r.reason).toMatch(/salt/);
    });
  });

  describe("effectiveNonce", () => {
    const svc = makeService();
    it("uses the raw nonce for direct", async () => {
      const r = svc.normalize((await directEnvelope()) as any);
      if (!r.ok) throw new Error("normalize failed");
      expect(svc.effectiveNonce(r.payment)).toBe(NONCE);
    });
    it("derives keccak256(to, maxFee, salt) for eip-3009", async () => {
      const r = svc.normalize((await eip3009Envelope()) as any);
      if (!r.ok) throw new Error("normalize failed");
      expect(svc.effectiveNonce(r.payment)).toBe(computeEip3009Nonce(PAY_TO, 2_000_000n, NONCE));
    });
  });

  describe("buildSettleCall (on-chain arg order)", () => {
    const svc = makeService();

    it("direct → settleX402PaymentDirect(from,to,asset,amount,maxFee,validBefore,nonce,sig)", async () => {
      const r = svc.normalize((await directEnvelope()) as any);
      if (!r.ok) throw new Error("normalize failed");
      const call = svc.buildSettleCall(r.payment);
      expect(call.method).toBe("settleX402PaymentDirect");
      expect(call.args).toEqual([
        payer.address,
        PAY_TO,
        APNTS,
        1_000_000n,
        1_000_000n,
        BigInt(FUTURE),
        NONCE,
        r.payment.signature,
      ]);
    });

    it("eip-3009 → settleX402Payment(from,to,asset,amount,maxFee,validAfter,validBefore,salt,sig)", async () => {
      const r = svc.normalize((await eip3009Envelope()) as any);
      if (!r.ok) throw new Error("normalize failed");
      const call = svc.buildSettleCall(r.payment);
      expect(call.method).toBe("settleX402Payment");
      expect(call.args).toEqual([
        payer.address,
        PAY_TO,
        USDC,
        2_000_000n,
        2_000_000n,
        0n,
        BigInt(FUTURE),
        NONCE, // salt
        r.payment.signature,
      ]);
    });
  });

  describe("verifySignatureOffChain (EOA recovery)", () => {
    const svc = makeService();

    it("accepts a valid direct X402PaymentAuthorization signature", async () => {
      const r = svc.normalize((await directEnvelope()) as any);
      if (!r.ok) throw new Error("normalize failed");
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v).toEqual({ ok: true, payer: payer.address });
    });

    it("rejects a direct signature from the wrong signer", async () => {
      const r = svc.normalize((await directEnvelope(stranger)) as any);
      if (!r.ok) throw new Error("normalize failed");
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v.ok).toBe(false);
    });

    it("rejects a direct payment whose amount was tampered after signing", async () => {
      const dto = await directEnvelope();
      // Bump amount in BOTH the requirements and authorization so it normalizes,
      // but the signature was over the original amount → recovery mismatches.
      dto.paymentRequirements.amount = "999999999";
      (dto.paymentPayload.payload.authorization as any).value = "999999999";
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v.ok).toBe(false);
    });

    it("rejects an expired direct authorization", async () => {
      const r = svc.normalize((await directEnvelope(payer, { validBefore: NOW_SEC - 1 })) as any);
      if (!r.ok) throw new Error("normalize failed");
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v.ok).toBe(false);
      if (v.ok) return;
      expect(v.reason).toMatch(/expired/i);
    });

    it("accepts a valid eip-3009 ReceiveWithAuthorization signature", async () => {
      const r = svc.normalize((await eip3009Envelope()) as any);
      if (!r.ok) throw new Error("normalize failed");
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v).toEqual({ ok: true, payer: payer.address });
    });

    it("rejects an expired eip-3009 payment", async () => {
      const r = svc.normalize((await eip3009Envelope(payer, { validBefore: NOW_SEC - 1 })) as any);
      if (!r.ok) throw new Error("normalize failed");
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v.ok).toBe(false);
    });
  });

  describe("disabled node", () => {
    it("verify/settle short-circuit when not enabled", async () => {
      const svc = makeService();
      expect(svc.isEnabled()).toBe(false);
      const dto = await directEnvelope();
      expect((await svc.verify(dto as any)).ok).toBe(false);
      expect((await svc.settle(dto as any)).ok).toBe(false);
    });
  });

  // ---- #480 item 2: chain-correct EIP-3009 token domain (no more "USDC" default) ----
  describe("chain-resolved EIP-3009 token domain (#480 item 2)", () => {
    const OP_CHAIN_ID = 10;
    // OP Mainnet USDC — its EIP-712 domain is name "USD Coin", version "2" (NOT "USDC").
    const USDC_OP = "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85";
    // The real OP USDC exposes DOMAIN_SEPARATOR() = hashDomain of its domain.
    const USDC_OP_DOMAIN_SEPARATOR = ethers.TypedDataEncoder.hashDomain({
      name: "USD Coin",
      version: "2",
      chainId: OP_CHAIN_ID,
      verifyingContract: USDC_OP,
    });

    const coder = ethers.AbiCoder.defaultAbiCoder();
    const sel = (sig: string) => ethers.id(sig).slice(0, 10);

    interface MockEip5267 {
      fields?: string; // bytes1 bitmap, default "0x0f" (name|version|chainId|verifyingContract)
      name: string;
      version: string;
      chainId?: number; // default OP_CHAIN_ID
      verifyingContract?: string; // default USDC_OP
      salt?: string; // default ZeroHash
      extensions?: number[]; // default []
    }

    interface MockBehavior {
      eip712Domain?: MockEip5267 | "revert";
      name?: string | "revert";
      version?: string | "revert";
      domainSeparator?: string | "revert";
    }

    /** Minimal fake provider — ethers v6 view calls go through runner.call(tx); no network. */
    function mockTokenProvider(behavior: MockBehavior) {
      const calls: string[] = [];
      return {
        calls,
        call: async (tx: { data: string }) => {
          const data = tx.data;
          calls.push(data.slice(0, 10));
          if (data.startsWith(sel("eip712Domain()"))) {
            if (!behavior.eip712Domain || behavior.eip712Domain === "revert")
              throw new Error("execution reverted");
            const e = behavior.eip712Domain;
            return coder.encode(
              ["bytes1", "string", "string", "uint256", "address", "bytes32", "uint256[]"],
              [
                e.fields ?? "0x0f",
                e.name,
                e.version,
                e.chainId ?? OP_CHAIN_ID,
                e.verifyingContract ?? USDC_OP,
                e.salt ?? ethers.ZeroHash,
                e.extensions ?? [],
              ]
            );
          }
          if (data.startsWith(sel("name()"))) {
            if (!behavior.name || behavior.name === "revert") throw new Error("execution reverted");
            return coder.encode(["string"], [behavior.name]);
          }
          if (data.startsWith(sel("version()"))) {
            if (!behavior.version || behavior.version === "revert")
              throw new Error("execution reverted");
            return coder.encode(["string"], [behavior.version]);
          }
          if (data.startsWith(sel("DOMAIN_SEPARATOR()"))) {
            if (!behavior.domainSeparator || behavior.domainSeparator === "revert")
              throw new Error("execution reverted");
            return coder.encode(["bytes32"], [behavior.domainSeparator]);
          }
          throw new Error("unexpected call " + data.slice(0, 10));
        },
      };
    }

    function makeOpService(provider: unknown, now?: () => number) {
      const svc = now
        ? new X402FacilitatorService(makeConfig({ x402ChainId: OP_CHAIN_ID }), makeRegistry(), now)
        : makeService({ x402ChainId: OP_CHAIN_ID });
      (svc as any).provider = provider;
      return svc;
    }

    /** EIP-3009 envelope on chain 10 signed under the given token domain; extra.name/version only when passed. */
    async function opEnvelope(
      signer: ethers.Wallet | ethers.HDNodeWallet,
      domainName: string,
      domainVersion: string,
      opts: {
        amount?: bigint;
        extraName?: string;
        extraVersion?: string;
        validBefore?: number;
      } = {}
    ) {
      const amount = opts.amount ?? 3_000_000n;
      const maxFee = amount;
      const salt = NONCE;
      const validBefore = opts.validBefore ?? FUTURE;
      const effNonce = computeEip3009Nonce(PAY_TO, maxFee, salt);
      const domain = {
        name: domainName,
        version: domainVersion,
        chainId: OP_CHAIN_ID,
        verifyingContract: USDC_OP,
      };
      const message = {
        from: signer.address,
        to: FACILITATOR, // EIP-3009 recipient is the facilitator contract
        value: amount,
        validAfter: 0n,
        validBefore: BigInt(validBefore),
        nonce: effNonce,
      };
      const signature = await signer.signTypedData(domain, RECEIVE_WITH_AUTH_TYPES as any, message);
      const extra: Record<string, unknown> = {
        settlement: "eip-3009",
        maxFee: maxFee.toString(),
        salt,
      };
      if (opts.extraName !== undefined) extra.name = opts.extraName;
      if (opts.extraVersion !== undefined) extra.version = opts.extraVersion;
      return {
        x402Version: 2,
        paymentPayload: {
          x402Version: 2,
          payload: {
            signature,
            authorization: {
              from: signer.address,
              to: PAY_TO,
              value: amount.toString(),
              validAfter: "0",
              validBefore: validBefore.toString(),
              nonce: salt,
            },
          },
        },
        paymentRequirements: {
          scheme: "exact",
          network: `eip155:${OP_CHAIN_ID}`,
          asset: USDC_OP,
          amount: amount.toString(),
          payTo: PAY_TO,
          maxTimeoutSeconds: 3600,
          extra,
        },
      };
    }

    it("verifies a chain-10 USDC payment with extra.name/version absent (ERC-5267 happy path, fields 0x0f)", async () => {
      const wallet = ethers.Wallet.createRandom();
      const dto = await opEnvelope(wallet, "USD Coin", "2");
      const provider = mockTokenProvider({
        // Full EIP-3009 domain unit: name|version|chainId|verifyingContract bits set,
        // chainId/verifyingContract matching this node + the asset.
        eip712Domain: {
          fields: "0x0f",
          name: "USD Coin",
          version: "2",
          chainId: OP_CHAIN_ID,
          verifyingContract: USDC_OP,
        },
      });
      const svc = makeOpService(provider);
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      expect(r.payment.tokenName).toBeUndefined();
      expect(r.payment.tokenVersion).toBeUndefined();
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v).toEqual({ ok: true, payer: wallet.address });
      expect(provider.calls[0]).toBe(sel("eip712Domain()"));
    });

    it('rejects the same signature when the domain is assumed to be name "USDC"', async () => {
      const wallet = ethers.Wallet.createRandom();
      // Signed under "USD Coin"/"2" but the request claims "USDC"/"2" → wrong domain → reject.
      const dto = await opEnvelope(wallet, "USD Coin", "2", {
        extraName: "USDC",
        extraVersion: "2",
      });
      const svc = makeOpService(
        mockTokenProvider({ eip712Domain: { name: "USD Coin", version: "2" } })
      );
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v.ok).toBe(false);
    });

    it("explicit extra.name/extra.version wins over the chain read (no RPC needed)", async () => {
      const wallet = ethers.Wallet.createRandom();
      const dto = await opEnvelope(wallet, "USD Coin", "2", {
        extraName: "USD Coin",
        extraVersion: "2",
      });
      const provider = mockTokenProvider({ eip712Domain: { name: "WRONG", version: "9" } });
      const svc = makeOpService(provider);
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v).toEqual({ ok: true, payer: wallet.address });
      expect(provider.calls).toHaveLength(0);
    });

    it("empty-string extra.name counts as absent → resolved from chain", async () => {
      const wallet = ethers.Wallet.createRandom();
      const dto = await opEnvelope(wallet, "USD Coin", "2", {
        extraName: "",
        extraVersion: "2",
      });
      const provider = mockTokenProvider({
        eip712Domain: { fields: "0x0f", name: "USD Coin", version: "2" },
      });
      const svc = makeOpService(provider);
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      expect(r.payment.tokenName).toBeUndefined(); // "" normalized away
      expect(r.payment.tokenVersion).toBe("2"); // supplied version kept
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v).toEqual({ ok: true, payer: wallet.address });
      expect(provider.calls[0]).toBe(sel("eip712Domain()"));
    });

    it("only extra.version supplied → only name() read (version() NOT called)", async () => {
      const wallet = ethers.Wallet.createRandom();
      const dto = await opEnvelope(wallet, "USD Coin", "2", { extraVersion: "2" });
      const provider = mockTokenProvider({
        eip712Domain: "revert",
        name: "USD Coin",
        version: "2", // would answer, but must not be called
      });
      const svc = makeOpService(provider);
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      expect(r.payment.tokenName).toBeUndefined();
      expect(r.payment.tokenVersion).toBe("2");
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v).toEqual({ ok: true, payer: wallet.address });
      expect(provider.calls).toContain(sel("name()"));
      expect(provider.calls).not.toContain(sel("version()"));
    });

    it("falls back to name()/version() + DOMAIN_SEPARATOR match when eip712Domain() reverts (OP-USDC fixture)", async () => {
      const wallet = ethers.Wallet.createRandom();
      const dto = await opEnvelope(wallet, "USD Coin", "2");
      // Models the real OP Mainnet USDC: no eip712Domain(), name "USD Coin",
      // version "2", DOMAIN_SEPARATOR() = hashDomain of exactly that domain.
      const provider = mockTokenProvider({
        eip712Domain: "revert",
        name: "USD Coin",
        version: "2",
        domainSeparator: USDC_OP_DOMAIN_SEPARATOR,
      });
      const svc = makeOpService(provider);
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v).toEqual({ ok: true, payer: wallet.address });
      expect(provider.calls).toContain(sel("name()"));
      expect(provider.calls).toContain(sel("version()"));
      expect(provider.calls).toContain(sel("DOMAIN_SEPARATOR()"));
    });

    it("rejects a DOMAIN_SEPARATOR mismatch on the legacy path", async () => {
      const wallet = ethers.Wallet.createRandom();
      const dto = await opEnvelope(wallet, "USD Coin", "2");
      const provider = mockTokenProvider({
        eip712Domain: "revert",
        name: "USD Coin",
        version: "2",
        domainSeparator: ethers.TypedDataEncoder.hashDomain({
          name: "WRONG",
          version: "2",
          chainId: OP_CHAIN_ID,
          verifyingContract: USDC_OP,
        }),
      });
      const svc = makeOpService(provider);
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v.ok).toBe(false);
      if (v.ok) return;
      expect(v.reason).toMatch(/DOMAIN_SEPARATOR mismatch/);
    });

    it("rejects an ERC-5267 bitmap without the version bit", async () => {
      const wallet = ethers.Wallet.createRandom();
      const dto = await opEnvelope(wallet, "USD Coin", "2");
      const provider = mockTokenProvider({
        // name|chainId|verifyingContract declared, version bit (0x02) unset.
        eip712Domain: { fields: "0x0d", name: "USD Coin", version: "2" },
      });
      const svc = makeOpService(provider);
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v.ok).toBe(false);
      if (v.ok) return;
      expect(v.reason).toMatch(/unsupported EIP-712 domain for /);
      expect(v.reason).toMatch(/version/);
    });

    it("rejects an ERC-5267 chainId mismatch", async () => {
      const wallet = ethers.Wallet.createRandom();
      const dto = await opEnvelope(wallet, "USD Coin", "2");
      const provider = mockTokenProvider({
        eip712Domain: { fields: "0x0f", name: "USD Coin", version: "2", chainId: 999 },
      });
      const svc = makeOpService(provider);
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v.ok).toBe(false);
      if (v.ok) return;
      expect(v.reason).toMatch(/unsupported EIP-712 domain for /);
      expect(v.reason).toMatch(/chainId 999 != this node's chainId 10/);
    });

    it("rejects an ERC-5267 verifyingContract mismatch", async () => {
      const wallet = ethers.Wallet.createRandom();
      const dto = await opEnvelope(wallet, "USD Coin", "2");
      const provider = mockTokenProvider({
        eip712Domain: {
          fields: "0x0f",
          name: "USD Coin",
          version: "2",
          verifyingContract: ethers.getAddress("0x" + "99".repeat(20)),
        },
      });
      const svc = makeOpService(provider);
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v.ok).toBe(false);
      if (v.ok) return;
      expect(v.reason).toMatch(/unsupported EIP-712 domain for /);
      expect(v.reason).toMatch(/verifyingContract/);
    });

    it("rejects an ERC-5267 salt bit (and does NOT fall back to name()/version())", async () => {
      const wallet = ethers.Wallet.createRandom();
      const dto = await opEnvelope(wallet, "USD Coin", "2");
      const provider = mockTokenProvider({
        eip712Domain: {
          fields: "0x1f", // salt bit (0x10) set
          name: "USD Coin",
          version: "2",
          salt: "0x" + "ab".repeat(32),
        },
        name: "USD Coin", // legacy path available but must not be used
        version: "2",
      });
      const svc = makeOpService(provider);
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v.ok).toBe(false);
      if (v.ok) return;
      expect(v.reason).toMatch(/unsupported EIP-712 domain for /);
      expect(v.reason).toMatch(/salt/);
      expect(provider.calls).not.toContain(sel("name()"));
    });

    it("rejects non-empty ERC-5267 extensions", async () => {
      const wallet = ethers.Wallet.createRandom();
      const dto = await opEnvelope(wallet, "USD Coin", "2");
      const provider = mockTokenProvider({
        eip712Domain: { fields: "0x0f", name: "USD Coin", version: "2", extensions: [1] },
      });
      const svc = makeOpService(provider);
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      const v = await svc.verifySignatureOffChain(r.payment);
      expect(v.ok).toBe(false);
      if (v.ok) return;
      expect(v.reason).toMatch(/unsupported EIP-712 domain for /);
      expect(v.reason).toMatch(/extensions/);
    });

    it("fails with a clear reason when neither read works, and does NOT cache the failure", async () => {
      const wallet = ethers.Wallet.createRandom();
      const dto = await opEnvelope(wallet, "USD Coin", "2");
      const behavior: MockBehavior = {
        eip712Domain: "revert",
        name: "revert",
        version: "revert",
      };
      const provider = mockTokenProvider(behavior);
      const svc = makeOpService(provider);
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      const v1 = await svc.verifySignatureOffChain(r.payment);
      expect(v1.ok).toBe(false);
      if (v1.ok) return;
      expect(v1.reason).toMatch(/cannot resolve EIP-712 domain for /);
      expect(v1.reason).toMatch(/supply extra\.name\/extra\.version/);
      // Failure must not be cached: once the token answers, the same payment verifies.
      behavior.eip712Domain = { fields: "0x0f", name: "USD Coin", version: "2" };
      const v2 = await svc.verifySignatureOffChain(r.payment);
      expect(v2).toEqual({ ok: true, payer: wallet.address });
    });

    it("caches a successful resolution per asset (no repeat RPC)", async () => {
      const wallet = ethers.Wallet.createRandom();
      const dto = await opEnvelope(wallet, "USD Coin", "2");
      const behavior: MockBehavior = {
        eip712Domain: { fields: "0x0f", name: "USD Coin", version: "2" },
      };
      const provider = mockTokenProvider(behavior);
      const svc = makeOpService(provider);
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      expect((await svc.verifySignatureOffChain(r.payment)).ok).toBe(true);
      const callsAfterFirst = provider.calls.length;
      behavior.eip712Domain = "revert"; // a fresh chain read would now fail — cache must serve it
      expect((await svc.verifySignatureOffChain(r.payment)).ok).toBe(true);
      expect(provider.calls.length).toBe(callsAfterFirst);
    });

    it("cache entries expire after the 1h TTL → re-read from chain", async () => {
      const wallet = ethers.Wallet.createRandom();
      // validBefore far enough out that advancing the clock past the TTL keeps it valid.
      const dto = await opEnvelope(wallet, "USD Coin", "2", { validBefore: NOW_SEC + 7200 });
      const behavior: MockBehavior = {
        eip712Domain: { fields: "0x0f", name: "USD Coin", version: "2" },
      };
      const provider = mockTokenProvider(behavior);
      let nowMs = NOW_MS;
      const svc = makeOpService(provider, () => nowMs);
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      expect((await svc.verifySignatureOffChain(r.payment)).ok).toBe(true);
      expect(provider.calls.filter(c => c === sel("eip712Domain()")).length).toBe(1);
      // Advance past the TTL (1h) → the cached entry is stale → chain re-read.
      nowMs += 60 * 60 * 1000 + 1;
      expect((await svc.verifySignatureOffChain(r.payment)).ok).toBe(true);
      expect(provider.calls.filter(c => c === sel("eip712Domain()")).length).toBe(2);
    });

    it("coalesces concurrent lookups for one asset into a single RPC round", async () => {
      const wallet = ethers.Wallet.createRandom();
      const dto = await opEnvelope(wallet, "USD Coin", "2");
      const provider = mockTokenProvider({
        eip712Domain: { fields: "0x0f", name: "USD Coin", version: "2" },
      });
      const svc = makeOpService(provider);
      const r = svc.normalize(dto as any);
      if (!r.ok) throw new Error("normalize failed");
      const [v1, v2] = await Promise.all([
        svc.verifySignatureOffChain(r.payment),
        svc.verifySignatureOffChain(r.payment),
      ]);
      expect(v1).toEqual({ ok: true, payer: wallet.address });
      expect(v2).toEqual({ ok: true, payer: wallet.address });
      expect(provider.calls.filter(c => c === sel("eip712Domain()")).length).toBe(1);
    });
  });

  // ---- #480 item 4: settlementId + receipt event proof ----
  describe("computeSettlementId / settle result (#480 item 4)", () => {
    const facilitatorIface = new ethers.Interface(X402_FACILITATOR_ABI);

    /** Encode an X402PaymentSettled log exactly as the contract would emit it. */
    function settledLog(
      from: string,
      to: string,
      asset: string,
      amount: bigint,
      fee: bigint,
      nonce: string,
      address: string = FACILITATOR
    ) {
      const enc = facilitatorIface.encodeEventLog(
        facilitatorIface.getEvent("X402PaymentSettled")!,
        [from, to, asset, amount, fee, nonce]
      );
      return { address, data: enc.data, topics: enc.topics };
    }

    /** Service whose settle reaches sendSettle with a mocked receipt. */
    function settleServiceWithReceipt(receipt: unknown) {
      const svc = makeService();
      (svc as any).wallet = {
        provider: { getFeeData: async () => ({ maxFeePerGas: 1n, maxPriorityFeePerGas: 1n }) },
      };
      (svc as any).contract = {
        getFunction: () => async () => ({ hash: "0xdeadbeef", wait: async () => receipt }),
      };
      return svc;
    }

    it("matches the fixed Foundry cast vectors (direct + eip-3009, no recomputation)", () => {
      const from = "0x1111111111111111111111111111111111111111";
      const to = "0x2222222222222222222222222222222222222222";
      const asset = "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85";
      const nonce = "0x3333333333333333333333333333333333333333333333333333333333333333";
      expect(computeSettlementId(from, to, asset, 1000000n, nonce)).toBe(
        "0x9968c16ae8574d7e48f772f8cc0673347167983d8a57e518f61ebffe8cddb2ab"
      );
      const salt = "0x4444444444444444444444444444444444444444444444444444444444444444";
      const eff = computeEip3009Nonce(to, 10000n, salt);
      expect(eff).toBe("0xf79df1949f98bae974f3e311f8d5e5be997da32635278a5eecb47ea0cd8ee839");
      expect(computeSettlementId(from, to, asset, 1000000n, eff)).toBe(
        "0xd9e74d326b68fd2cb9fbb97715c122ff0ab7ac1d1930e51dbbe911e6d06d7880"
      );
    });

    it("matches an independent AbiCoder+keccak256 vector (direct scheme, raw nonce)", () => {
      const expected = ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["address", "address", "address", "uint256", "bytes32"],
          [payer.address, PAY_TO, APNTS, 1_000_000n, NONCE]
        )
      );
      expect(computeSettlementId(payer.address, PAY_TO, APNTS, 1_000_000n, NONCE)).toBe(expected);
    });

    it("matches an independent vector (eip-3009 scheme, effective nonce)", () => {
      const eff = computeEip3009Nonce(PAY_TO, 2_000_000n, NONCE);
      const expected = ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["address", "address", "address", "uint256", "bytes32"],
          [payer.address, PAY_TO, USDC, 2_000_000n, eff]
        )
      );
      expect(computeSettlementId(payer.address, PAY_TO, USDC, 2_000_000n, eff)).toBe(expected);
    });

    it("settle returns the settlementId of the effective nonce for both schemes (matching event present)", async () => {
      const directReceipt = {
        status: 1,
        logs: [settledLog(payer.address, PAY_TO, APNTS, 1_000_000n, 2_000n, NONCE)],
      };
      let svc = settleServiceWithReceipt(directReceipt);
      const d = await svc.settle((await directEnvelope()) as any);
      expect(d.ok).toBe(true);
      if (!d.ok) return;
      expect(d.txHash).toBe("0xdeadbeef");
      expect(d.settlementId).toBe(
        computeSettlementId(payer.address, PAY_TO, APNTS, 1_000_000n, NONCE)
      );

      const eff = computeEip3009Nonce(PAY_TO, 2_000_000n, NONCE);
      const eipReceipt = {
        status: 1,
        logs: [settledLog(payer.address, PAY_TO, USDC, 2_000_000n, 4_000n, eff)],
      };
      svc = settleServiceWithReceipt(eipReceipt);
      const e = await svc.settle((await eip3009Envelope()) as any);
      expect(e.ok).toBe(true);
      if (!e.ok) return;
      expect(e.settlementId).toBe(
        computeSettlementId(payer.address, PAY_TO, USDC, 2_000_000n, eff)
      );
    });

    it("fails when a status-1 receipt has no X402PaymentSettled event", async () => {
      const svc = settleServiceWithReceipt({ status: 1, logs: [] });
      const d = await svc.settle((await directEnvelope()) as any);
      expect(d.ok).toBe(false);
      if (d.ok) return;
      expect(d.reason).toBe(
        "settlement tx 0xdeadbeef mined but no matching X402PaymentSettled event"
      );
    });

    it("fails when the event's amount does not match the payment", async () => {
      const svc = settleServiceWithReceipt({
        status: 1,
        logs: [settledLog(payer.address, PAY_TO, APNTS, 999_999n, 2_000n, NONCE)],
      });
      const d = await svc.settle((await directEnvelope()) as any);
      expect(d.ok).toBe(false);
      if (d.ok) return;
      expect(d.reason).toMatch(/no matching X402PaymentSettled event/);
    });

    it("fails when the event comes from a different contract address", async () => {
      const svc = settleServiceWithReceipt({
        status: 1,
        logs: [
          settledLog(
            payer.address,
            PAY_TO,
            APNTS,
            1_000_000n,
            2_000n,
            NONCE,
            ethers.getAddress("0x" + "77".repeat(20))
          ),
        ],
      });
      const d = await svc.settle((await directEnvelope()) as any);
      expect(d.ok).toBe(false);
      if (d.ok) return;
      expect(d.reason).toMatch(/no matching X402PaymentSettled event/);
    });

    it("succeeds only with a matching event (from/to/asset/amount/nonce) and returns the settlementId", async () => {
      const eff = computeEip3009Nonce(PAY_TO, 2_000_000n, NONCE);
      // Wrong nonce in the event → failure; correct nonce → success.
      const bad = settleServiceWithReceipt({
        status: 1,
        logs: [settledLog(payer.address, PAY_TO, USDC, 2_000_000n, 4_000n, ethers.ZeroHash)],
      });
      const r1 = await bad.settle((await eip3009Envelope()) as any);
      expect(r1.ok).toBe(false);

      const good = settleServiceWithReceipt({
        status: 1,
        logs: [settledLog(payer.address, PAY_TO, USDC, 2_000_000n, 4_000n, eff)],
      });
      const r2 = await good.settle((await eip3009Envelope()) as any);
      expect(r2.ok).toBe(true);
      if (!r2.ok) return;
      expect(r2.settlementId).toBe(
        computeSettlementId(payer.address, PAY_TO, USDC, 2_000_000n, eff)
      );
    });
  });

  // ---- #480 item 5: X402_MIN_AMOUNTS per-asset minimum ----
  describe("X402_MIN_AMOUNTS per-asset minimum (#480 item 5)", () => {
    const MIN = 100_000n;
    const minCfg = { x402MinAmounts: `${USDC}:${MIN}` };

    it("parseMinAmounts: empty → no minimum; malformed entry → null", () => {
      expect(parseMinAmounts(undefined)?.size).toBe(0);
      expect(parseMinAmounts("")?.size).toBe(0);
      expect(parseMinAmounts(` ${USDC} : 100000 , `)?.get(USDC.toLowerCase())).toBe(100000n);
      expect(parseMinAmounts("0x123:5")).toBeNull();
      expect(parseMinAmounts(`${USDC}:-5`)).toBeNull();
      expect(parseMinAmounts(`${USDC}:12.5`)).toBeNull();
      expect(parseMinAmounts(`${USDC}:`)).toBeNull();
      expect(parseMinAmounts(`:100`)).toBeNull();
      expect(parseMinAmounts(`${USDC}:5,garbage`)).toBeNull();
    });

    it("parseMinAmounts: strict key canonicalization and value bounds", () => {
      // Unprefixed / ICAP forms rejected; key canonicalized via getAddress().toLowerCase().
      expect(parseMinAmounts(`${USDC.slice(2)}:5`)).toBeNull();
      expect(parseMinAmounts(`XE7...icaptest:5`)).toBeNull();
      // Mixed-case with a broken EIP-55 checksum → rejected.
      const badChecksum = "0x0b2c639C533813f4Aa9D7837CAf62653d097Ff85";
      expect(parseMinAmounts(`${badChecksum}:5`)).toBeNull();
      // Checksummed address canonicalizes to the lower-cased key.
      const opUsdc = "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85";
      expect(parseMinAmounts(`${opUsdc}:7`)?.get(opUsdc.toLowerCase())).toBe(7n);
      // Duplicate assets after canonicalization → null.
      expect(parseMinAmounts(`${USDC}:5,${USDC.toLowerCase()}:6`)).toBeNull();
      // Values above 2^256-1 rejected; exactly 2^256-1 accepted.
      expect(parseMinAmounts(`${USDC}:${2n ** 256n}`)).toBeNull();
      expect(parseMinAmounts(`${USDC}:${2n ** 256n - 1n}`)?.get(USDC.toLowerCase())).toBe(
        2n ** 256n - 1n
      );
      // A non-empty raw value yielding zero entries (e.g. ",") → null.
      expect(parseMinAmounts(",")).toBeNull();
      expect(parseMinAmounts(" , ")).toBeNull();
      // A single trailing comma after valid entries stays accepted.
      expect(parseMinAmounts(`${USDC}:5,`)?.get(USDC.toLowerCase())).toBe(5n);
      expect(parseMinAmounts(`${USDC}:5,,`)).toBeNull();
      expect(parseMinAmounts(`,${USDC}:5`)).toBeNull();
    });

    it("rejects below / accepts equal / accepts above the minimum", async () => {
      const svc = makeService(minCfg);
      const below = svc.normalize((await eip3009Envelope(payer, { amount: MIN - 1n })) as any);
      expect(below.ok).toBe(false);
      if (!below.ok) {
        expect(below.reason).toBe(`amount ${MIN - 1n} below minimum ${MIN} for asset ${USDC}`);
      }
      expect(svc.normalize((await eip3009Envelope(payer, { amount: MIN })) as any).ok).toBe(true);
      expect(svc.normalize((await eip3009Envelope(payer, { amount: MIN + 1n })) as any).ok).toBe(
        true
      );
    });

    it("matches the configured asset case-insensitively", async () => {
      // FACILITATOR is the mixed-case checksummed form; the request sends it lower-cased.
      const svc = makeService({ x402MinAmounts: `${FACILITATOR}:50000` });
      const dto = await eip3009Envelope(payer, { amount: 49_999n });
      dto.paymentRequirements.asset = FACILITATOR.toLowerCase();
      const r = svc.normalize(dto as any);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.reason).toMatch(/below minimum 50000 for asset /);
    });

    it("leaves assets without a configured minimum unaffected", async () => {
      const svc = makeService(minCfg);
      // aPNTs (direct) has no minimum configured — even 1 base unit normalizes fine.
      expect(svc.normalize((await directEnvelope(payer, { amount: 1n })) as any).ok).toBe(true);
    });

    it("verify and settle both reject a below-minimum payment identically", async () => {
      const svc = makeService(minCfg);
      (svc as any).wallet = {}; // make isEnabled() true without network
      (svc as any).contract = {};
      const dto = await eip3009Envelope(payer, { amount: MIN - 1n });
      const v = await svc.verify(dto as any);
      const s = await svc.settle(dto as any);
      for (const r of [v, s]) {
        expect(r.ok).toBe(false);
        if (!r.ok) expect(r.reason).toMatch(/below minimum/);
      }
    });

    it("advertises minAmounts in /supported extra only when configured", () => {
      const withMin = makeService(minCfg).supported();
      expect((withMin.kinds[0].extra as any).minAmounts).toEqual({
        [USDC.toLowerCase()]: MIN.toString(),
      });
      const without = makeService().supported();
      expect("minAmounts" in (without.kinds[0].extra as any)).toBe(false);
    });

    it("malformed X402_MIN_AMOUNTS fails the module CLOSED at bootstrap", () => {
      const warn = jest.spyOn(Logger.prototype, "warn").mockImplementation(() => undefined);
      try {
        for (const bad of ["notanaddress:100", `${USDC}:12.5`, `${USDC}:`, ":100"]) {
          const svc = makeService({
            x402FacilitatorEnabled: true,
            x402OperatorPk: "0x" + "33".repeat(32),
            x402RpcUrl: "http://localhost:8545",
            x402MinAmounts: bad,
          });
          svc.onApplicationBootstrap();
          expect(svc.isEnabled()).toBe(false);
        }
        expect(warn).toHaveBeenCalledWith(expect.stringMatching(/X402_MIN_AMOUNTS/));
      } finally {
        warn.mockRestore();
      }
    });

    it("valid X402_MIN_AMOUNTS boots enabled", () => {
      const svc = makeService({
        x402FacilitatorEnabled: true,
        x402OperatorPk: "0x" + "33".repeat(32),
        x402RpcUrl: "http://localhost:8545",
        x402MinAmounts: `${USDC}:100000`,
      });
      svc.onApplicationBootstrap();
      expect(svc.isEnabled()).toBe(true);
    });
  });
});
