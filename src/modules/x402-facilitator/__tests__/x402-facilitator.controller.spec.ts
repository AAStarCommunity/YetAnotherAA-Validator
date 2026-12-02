import { ethers } from "ethers";
import { X402FacilitatorController } from "../x402-facilitator.controller.js";
import { computeSettlementId, computeEip3009Nonce } from "../x402-facilitator.constants.js";

/**
 * Controller-level contract for #480 item 4: the /settle success body must carry
 * `settlementId` next to `transaction` / `network` / `payer`. The expected value is
 * recomputed independently here with AbiCoder + keccak256 (both settlement schemes).
 */
describe("X402FacilitatorController /settle response", () => {
  const CHAIN_ID = 11155111;
  const PAY_TO = ethers.getAddress("0x" + "44".repeat(20));
  const USDC = ethers.getAddress("0x" + "11".repeat(20));
  const PAYER = ethers.getAddress("0x" + "22".repeat(20));
  const NONCE = "0x" + "55".repeat(32);

  function controllerWith(settleResult: unknown) {
    const service = {
      isEnabled: () => true,
      networkId: () => `eip155:${CHAIN_ID}`,
      settle: async () => settleResult,
    };
    return new X402FacilitatorController(service as any);
  }

  it("carries settlementId next to transaction/network/payer (direct scheme, raw nonce)", async () => {
    const settlementId = computeSettlementId(PAYER, PAY_TO, USDC, 1_000_000n, NONCE);
    // Independent vector: keccak256(abi.encode(from,to,asset,amount,nonce)).
    const expected = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["address", "address", "address", "uint256", "bytes32"],
        [PAYER, PAY_TO, USDC, 1_000_000n, NONCE]
      )
    );
    expect(settlementId).toBe(expected);

    const ctrl = controllerWith({ ok: true, txHash: "0xdeadbeef", payer: PAYER, settlementId });
    const body = await ctrl.settle({} as any);
    expect(body).toEqual({
      success: true,
      transaction: "0xdeadbeef",
      network: `eip155:${CHAIN_ID}`,
      payer: PAYER,
      settlementId: expected,
    });
  });

  it("carries settlementId for the eip-3009 scheme (effective nonce)", async () => {
    const eff = computeEip3009Nonce(PAY_TO, 2_000_000n, NONCE);
    const expected = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["address", "address", "address", "uint256", "bytes32"],
        [PAYER, PAY_TO, USDC, 2_000_000n, eff]
      )
    );
    const ctrl = controllerWith({
      ok: true,
      txHash: "0xcafe",
      payer: PAYER,
      settlementId: expected,
    });
    const body = await ctrl.settle({} as any);
    expect(body.success).toBe(true);
    expect(body.transaction).toBe("0xcafe"); // kept
    expect(body.settlementId).toBe(expected);
  });

  it("failure body is unchanged (success:false + errorReason, no settlementId)", async () => {
    const ctrl = controllerWith({ ok: false, reason: "boom" });
    const body = await ctrl.settle({} as any);
    expect(body).toEqual({ success: false, errorReason: "boom" });
  });
});
