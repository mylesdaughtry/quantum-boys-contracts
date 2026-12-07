#!/usr/bin/env bash
# The whole launch, rehearsed on a throwaway local chain (anvil), the way the real one runs:
#   plan -> the treasury signs -> run -> re-check -> a trial sale.
#
# The art is whatever art/build holds (build it first: python3 -I art/build_art.py, or --stand-in).
# Both verifiers are the real ones. The treasury's two keys are throwaway ones made here: the
# Falcon key with the wallet's key tool (wallet/cli.js), the SLH-DSA key with OpenSSL (3.5 or
# later), so both ways of making keys are exercised. Nothing leaves this machine, and the files it
# writes (deploy/31337, forge's broadcast and cache for chain 31337) are removed when it ends.
#
# Usage, from contracts/:  bash script/rehearse-local.sh
set -euo pipefail
cd "$(dirname "$0")/.."

RPC=http://127.0.0.1:8545
DEPLOYER=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 # anvil's first test account
BUYER=0x70997970C51812dc3A010C7d01b50e0d17dc79C8    # anvil's second test account
S=script/DeployQuantumBoys.s.sol:DeployQuantumBoys
KEYTOOL="node ../wallet/cli.js"

if [ -n "$(ls -A deploy/31337 2>/dev/null)" ] || [ -e broadcast/DeployQuantumBoys.s.sol/31337 ]; then
  echo "deploy/31337 or broadcast/DeployQuantumBoys.s.sol/31337 has files from an earlier run; move them away first" >&2
  exit 1
fi
if [ ! -f ../art/build/art.bin ]; then
  echo "no art/build/art.bin: run  python3 -I art/build_art.py  (or --stand-in) first" >&2
  exit 1
fi
echo "== 0. the art file holds only drawings (nothing that runs code or loads another file)"
python3 -I ../art/build_art.py --check ../art/build/art.bin
echo "== 0. a full rebuild (the checks compare the deployed code with this build)"
forge build --force >/dev/null
KEYS=$(mktemp -d)
anvil --hardfork osaka --silent &
ANVIL=$!
trap 'kill $ANVIL 2>/dev/null; rm -rf "$KEYS" deploy/31337 broadcast/DeployQuantumBoys.s.sol/31337 cache/DeployQuantumBoys.s.sol/31337; rmdir broadcast/DeployQuantumBoys.s.sol broadcast cache/DeployQuantumBoys.s.sol 2>/dev/null || true' EXIT
until cast chain-id --rpc-url $RPC >/dev/null 2>&1; do sleep 0.2; done

echo "== 1. the treasury's two keys (throwaway)"
mkdir -p deploy/31337
export QB_KEY_PASSWORD="rehearsal only, throwaway"
$KEYTOOL falcon-keygen --out "$KEYS" | tail -1
cp "$KEYS/falcon.pub" deploy/31337/treasury-falcon.pub
openssl genpkey -algorithm SLH-DSA-SHA2-128s -out "$KEYS/slh.pem"
openssl pkey -in "$KEYS/slh.pem" -pubout -outform DER | tail -c 32 >deploy/31337/treasury-slh.pub
export EXPECTED_CHAIN_ID=31337 ALLOW_PLACEHOLDER_ART=true
export TREASURY_FALCON_PK=deploy/31337/treasury-falcon.pub TREASURY_SLH_PK=deploy/31337/treasury-slh.pub

echo "== 2. plan"
forge script $S --sig "plan()" --rpc-url $RPC --sender $DEPLOYER

echo "== 3. the treasury signs, each key on its own, only what the key tool rebuilt itself"
# The key tool rebuilds the launch message from the chain, the deployer, its nonce and both public
# keys, and refuses a sign-this.bin that differs. OpenSSL checks nothing, so check-launch runs first.
LAUNCH="--chain 31337 --deployer $DEPLOYER --nonce 0"
$KEYTOOL falcon-sign --key "$KEYS/falcon.key.json" --in deploy/31337/sign-this.bin --out deploy/31337/treasury-falcon.sig $LAUNCH --slh-pub deploy/31337/treasury-slh.pub
$KEYTOOL check-launch $LAUNCH --falcon-pub "$KEYS/falcon.pub" --slh-pub deploy/31337/treasury-slh.pub --in deploy/31337/sign-this.bin
openssl pkeyutl -sign -rawin -inkey "$KEYS/slh.pem" -in deploy/31337/sign-this.bin -out deploy/31337/treasury-slh.sig

echo "== 4. run"
NOW=$(cast block latest --field timestamp --rpc-url $RPC)
export PLAN_NONCE=0 MINT_START=$((NOW + 86400)) MINT_END=$((NOW + 8 * 86400))
export TREASURY_FALCON_SIG=deploy/31337/treasury-falcon.sig TREASURY_SLH_SIG=deploy/31337/treasury-slh.sig
forge script $S --rpc-url $RPC --broadcast --unlocked --sender $DEPLOYER --slow

echo "== 5. re-check the live contracts"
SENT=$(cast nonce $DEPLOYER --rpc-url $RPC)
BOYS=$(cast compute-address $DEPLOYER --nonce $((SENT - 1)) | awk '{print $NF}') # the last transaction
TREASURY=$(cast call $BOYS "treasury()(address)" --rpc-url $RPC)
QB_BOYS=$BOYS forge script $S --sig "verifyDeployment()" --rpc-url $RPC
# Every transaction on this chain so far is the launch's (anvil puts each in its own block).
LAUNCH_GAS=0
for b in $(seq 1 "$(cast block-number --rpc-url $RPC)"); do
  LAUNCH_GAS=$((LAUNCH_GAS + $(cast block "$b" --field gasUsed --rpc-url $RPC)))
done
echo "the launch used $LAUNCH_GAS gas in $(cast nonce $DEPLOYER --rpc-url $RPC) transactions"

echo "== 6. a trial sale on the live contracts"
cast rpc evm_increaseTime 86400 --rpc-url $RPC >/dev/null
cast rpc evm_mine --rpc-url $RPC >/dev/null
cast send $BOYS "mint(address,uint256)" $TREASURY 1 --value 0.015ether --unlocked --from $BUYER --rpc-url $RPC >/dev/null
cast send $BOYS "mint(address,uint256)" $BUYER 1 --value 0.015ether --unlocked --from $BUYER --rpc-url $RPC >/dev/null
cast send $BOYS "withdraw()" --unlocked --from $BUYER --rpc-url $RPC >/dev/null
echo "Boy #1, minted into the treasury Seal, sealed: $(cast call $BOYS 'isSealed(uint256)(bool)' 1 --rpc-url $RPC)"
echo "Boy #2, minted to a plain wallet, sealed:     $(cast call $BOYS 'isSealed(uint256)(bool)' 2 --rpc-url $RPC)"
echo "treasury got $(cast balance $TREASURY --ether --rpc-url $RPC) ETH (all of it: 2 x 0.015)"
FRESH=false QB_BOYS=$BOYS forge script $S --sig "verifyDeployment()" --rpc-url $RPC >/dev/null
echo "re-check after the sale started (FRESH=false): passed"
echo "== rehearsal passed"
