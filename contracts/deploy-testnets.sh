#!/usr/bin/env bash
# Deploy QubixLedgerRegistry to all 8 testnets at one CREATE2 address.
# Uses a Foundry keystore account (never a plaintext private key):
#   cast wallet import qubix-deployer --interactive
#   ./deploy-testnets.sh qubix-deployer
# RPC URLs can be overridden with QUBIX_RPC_<KEY>, e.g. QUBIX_RPC_SEPOLIA=https://...
set -euo pipefail
ACCOUNT="${1:?usage: ./deploy-testnets.sh <foundry-keystore-account>}"
cd "$(dirname "$0")"
declare -A RPC=(
  [SEPOLIA]="${QUBIX_RPC_SEPOLIA:-https://ethereum-sepolia-rpc.publicnode.com}"
  [ARBITRUM_SEPOLIA]="${QUBIX_RPC_ARBITRUM_SEPOLIA:-https://arbitrum-sepolia-rpc.publicnode.com}"
  [OPTIMISM_SEPOLIA]="${QUBIX_RPC_OPTIMISM_SEPOLIA:-https://optimism-sepolia-rpc.publicnode.com}"
  [BASE_SEPOLIA]="${QUBIX_RPC_BASE_SEPOLIA:-https://base-sepolia-rpc.publicnode.com}"
  [POLYGON_AMOY]="${QUBIX_RPC_POLYGON_AMOY:-https://polygon-amoy-bor-rpc.publicnode.com}"
  [BSC_TESTNET]="${QUBIX_RPC_BSC_TESTNET:-https://bsc-testnet-rpc.publicnode.com}"
  [AVALANCHE_FUJI]="${QUBIX_RPC_AVALANCHE_FUJI:-https://avalanche-fuji-c-chain-rpc.publicnode.com}"
  [LINEA_SEPOLIA]="${QUBIX_RPC_LINEA_SEPOLIA:-https://rpc.sepolia.linea.build}"
)
for net in "${!RPC[@]}"; do
  echo "== $net"
  forge script script/Deploy.s.sol:Deploy --rpc-url "${RPC[$net]}" --account "$ACCOUNT" --broadcast || echo "!! $net failed (check faucet balance / CREATE2 factory availability)"
done
