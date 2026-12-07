// Where Quantum Boys lives on each network, by chain id. Filled in after the launch:
//   - falconVerifier, slhVerifier, registry, sealFactory: from contracts/deploy/<chain id>/plan.json
//     (also printed by `node cli.js check-launch`, rebuilt from the deployer and its nonce);
//   - sealImplementation: the Seal template, printed by `node cli.js check-launch` (the factory
//     makes it in its constructor);
//   - boys: the QuantumBoys address the deploy prints;
//   - fromBlock: the block the Falcon verifier was deployed in (the launch's first), so the page
//     reads events from there.
//
// The page refuses to run if the chain reports a different factory, template or registry than the
// ones pinned here, and computes every Seal address from the pinned values. A network not listed
// here can still be used by pasting the three addresses into the page; it then reads the factory,
// template and registry from the node, shows them, and warns that they were not checked.
export const DEPLOYMENTS = {
  // 1: {
  //   name: 'Ethereum',
  //   boys: '0x…',
  //   falconVerifier: '0x…',
  //   slhVerifier: '0x…',
  //   registry: '0x…',
  //   sealFactory: '0x…',
  //   sealImplementation: '0x…',
  //   fromBlock: '0x…',
  // },
};

// Rough gas use, measured on a local chain with the real verifiers (wallet/test/e2e.test.js), to
// show what an action costs before it is sent.
export const GAS = {
  createSeal: 6_400_000n,
  queue: 4_200_000n,
  run: 150_000n,
  cancelOrder: 4_150_000n,
  executeWithBoth: 6_300_000n,
  takeBack: 8_450_000n, // cancel + new backup key + end lockdown in one (8.44M measured)
  lockdown: 2_300_000n,
  startRecovery: 2_350_000n,
  finishRecovery: 4_200_000n,
  mint: 120_000n,
  transfer: 80_000n,
  buy: 120_000n,
};
