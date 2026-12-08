#!/usr/bin/env node
// Try the wallet by hand on a throwaway local chain: starts anvil on port 8545 with the whole
// launch deployed (real verifiers), prints the addresses, and runs until Ctrl-C, then removes
// what it wrote. In another terminal: `node serve.js`, then open
//   http://127.0.0.1:8080/?rpc=http://127.0.0.1:8545
// and paste the three addresses. The page then sends from anvil's first test account.
import { deployLocal } from './local-deploy.js';

const port = Number(process.env.PORT ?? 8545);
const local = await deployLocal({ port, mintStartIn: 60, say: (m) => console.log(`  ${m}`) });
const stop = () => {
  local.stop();
  process.exit(0);
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);

console.log(`
Local chain ready at ${local.rpc} (the sale opens in a minute).
  QuantumBoys       ${local.boys}
  Falcon verifier   ${local.plan.falconVerifier}
  SLH-DSA verifier  ${local.plan.slhDsaVerifier}

Skip time ahead 3 days (repeat it for a longer wait in the box, or for the 7-day recovery):
  cast rpc evm_increaseTime 259200 --rpc-url ${local.rpc} && cast rpc evm_mine --rpc-url ${local.rpc}

Ctrl-C stops the chain and removes what this wrote.`);
setInterval(() => {}, 1 << 30);
