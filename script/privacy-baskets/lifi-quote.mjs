// Prints the LI.FI calldata for one same-chain swap on Robinhood Chain, ABI-encoded as `bytes` (hex), for Foundry ffi:
//   node script/privacy-baskets/lifi-quote.mjs <fromToken> <toToken> <fromAmount> <sender> [slippage=0.005]
// The sender is also the receiver (the basket contract or the vault). Refuses a quote whose target is not the LI.FI
// diamond. Uses LIFI_API_URL (default https://li.quest/v1) and LIFI_API_KEY if set.
const DIAMOND = "0xb477751b76cf82d00a686a1232f5fcd772414af3";
const [fromToken, toToken, fromAmount, sender, slippage = "0.005"] = process.argv.slice(2);
if (!fromToken || !toToken || !fromAmount || !sender) {
  console.error("usage: lifi-quote.mjs <fromToken> <toToken> <fromAmount> <sender> [slippage]");
  process.exit(2);
}
const base = process.env.LIFI_API_URL ?? "https://li.quest/v1";
const qs = new URLSearchParams({
  fromChain: "4663", toChain: "4663", fromToken, toToken, fromAmount, fromAddress: sender, toAddress: sender, slippage,
  integrator: process.env.LIFI_INTEGRATOR ?? "calyx",
});
const headers = process.env.LIFI_API_KEY ? { "x-lifi-api-key": process.env.LIFI_API_KEY } : {};
let last;
for (let attempt = 0; attempt < 4; attempt++) {
  const r = await fetch(`${base}/quote?${qs}`, { headers });
  const j = await r.json().catch(() => ({}));
  if (r.ok && j.transactionRequest) {
    if (j.transactionRequest.to.toLowerCase() !== DIAMOND) throw new Error(`quote target ${j.transactionRequest.to} is not the LI.FI diamond`);
    const data = j.transactionRequest.data.slice(2);
    const len = data.length / 2;
    const pad = (h) => h.padEnd(Math.ceil(h.length / 64) * 64, "0");
    // abi.encode(bytes): offset 0x20, length, data padded to 32 bytes
    process.stdout.write("0x" + (32).toString(16).padStart(64, "0") + len.toString(16).padStart(64, "0") + pad(data));
    process.exit(0);
  }
  last = `${r.status} ${JSON.stringify(j).slice(0, 300)}`;
  await new Promise((res) => setTimeout(res, 1500 * (attempt + 1)));
}
console.error(`no quote: ${last}`);
process.exit(1);
