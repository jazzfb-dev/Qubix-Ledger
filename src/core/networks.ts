// The 8 initial EVM networks (mainnet + testnet), a local devnet, and runtime configuration.
// Every RPC URL and registry address can be overridden with env vars or qubix.config.json.

import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { checksumAddress, isAddress } from './abi.ts';

export type NetworkSet = 'mainnet' | 'testnet' | 'devnet';

export interface Network {
  key: string;          // e.g. "ethereum", "sepolia"
  name: string;
  family: string;       // shared across mainnet/testnet: "ethereum", "arbitrum", ...
  chainId: number;
  rpc: string;
  symbol: string;
  explorer: string;
  registry?: string;    // QubixLedgerRegistry address, if deployed
  fromBlock: string;    // first block to search for KeyRegistered logs
}

type Def = Omit<Network, 'registry' | 'fromBlock'>;

const MAINNETS: Def[] = [
  { key: 'ethereum', family: 'ethereum', name: 'Ethereum', chainId: 1, rpc: 'https://ethereum-rpc.publicnode.com', symbol: 'ETH', explorer: 'https://etherscan.io' },
  { key: 'arbitrum', family: 'arbitrum', name: 'Arbitrum One', chainId: 42161, rpc: 'https://arbitrum-one-rpc.publicnode.com', symbol: 'ETH', explorer: 'https://arbiscan.io' },
  { key: 'optimism', family: 'optimism', name: 'OP Mainnet', chainId: 10, rpc: 'https://optimism-rpc.publicnode.com', symbol: 'ETH', explorer: 'https://optimistic.etherscan.io' },
  { key: 'base', family: 'base', name: 'Base', chainId: 8453, rpc: 'https://base-rpc.publicnode.com', symbol: 'ETH', explorer: 'https://basescan.org' },
  { key: 'polygon', family: 'polygon', name: 'Polygon PoS', chainId: 137, rpc: 'https://polygon-bor-rpc.publicnode.com', symbol: 'POL', explorer: 'https://polygonscan.com' },
  { key: 'bsc', family: 'bsc', name: 'BNB Smart Chain', chainId: 56, rpc: 'https://bsc-rpc.publicnode.com', symbol: 'BNB', explorer: 'https://bscscan.com' },
  { key: 'avalanche', family: 'avalanche', name: 'Avalanche C-Chain', chainId: 43114, rpc: 'https://avalanche-c-chain-rpc.publicnode.com', symbol: 'AVAX', explorer: 'https://snowtrace.io' },
  { key: 'linea', family: 'linea', name: 'Linea', chainId: 59144, rpc: 'https://linea-rpc.publicnode.com', symbol: 'ETH', explorer: 'https://lineascan.build' },
];

const TESTNETS: Def[] = [
  { key: 'sepolia', family: 'ethereum', name: 'Ethereum Sepolia', chainId: 11155111, rpc: 'https://ethereum-sepolia-rpc.publicnode.com', symbol: 'ETH', explorer: 'https://sepolia.etherscan.io' },
  { key: 'arbitrum-sepolia', family: 'arbitrum', name: 'Arbitrum Sepolia', chainId: 421614, rpc: 'https://arbitrum-sepolia-rpc.publicnode.com', symbol: 'ETH', explorer: 'https://sepolia.arbiscan.io' },
  { key: 'optimism-sepolia', family: 'optimism', name: 'OP Sepolia', chainId: 11155420, rpc: 'https://optimism-sepolia-rpc.publicnode.com', symbol: 'ETH', explorer: 'https://sepolia-optimism.etherscan.io' },
  { key: 'base-sepolia', family: 'base', name: 'Base Sepolia', chainId: 84532, rpc: 'https://base-sepolia-rpc.publicnode.com', symbol: 'ETH', explorer: 'https://sepolia.basescan.org' },
  { key: 'polygon-amoy', family: 'polygon', name: 'Polygon Amoy', chainId: 80002, rpc: 'https://polygon-amoy-bor-rpc.publicnode.com', symbol: 'POL', explorer: 'https://amoy.polygonscan.com' },
  { key: 'bsc-testnet', family: 'bsc', name: 'BNB Testnet', chainId: 97, rpc: 'https://bsc-testnet-rpc.publicnode.com', symbol: 'tBNB', explorer: 'https://testnet.bscscan.com' },
  { key: 'avalanche-fuji', family: 'avalanche', name: 'Avalanche Fuji', chainId: 43113, rpc: 'https://avalanche-fuji-c-chain-rpc.publicnode.com', symbol: 'AVAX', explorer: 'https://testnet.snowtrace.io' },
  { key: 'linea-sepolia', family: 'linea', name: 'Linea Sepolia', chainId: 59141, rpc: 'https://rpc.sepolia.linea.build', symbol: 'ETH', explorer: 'https://sepolia.lineascan.build' },
];

/** Local simulated chains (see src/devnet). Same 8 families, served by one process. */
export const DEVNET_PORT = 8545;
const devnetDefs = (port: number): Def[] => TESTNETS.map(t => ({
  ...t, key: `dev-${t.family}`, name: `Devnet ${t.family}`, rpc: `http://127.0.0.1:${port}/rpc/${t.chainId}`, explorer: '',
}));
export const DEVNET_REGISTRY = '0x' + '0'.repeat(36) + 'b1c5'; // fixed demo registry address

export interface QubixConfig {
  registry?: string;                                   // default registry address for all networks (CREATE2)
  networks?: Record<string, { rpc?: string; registry?: string; fromBlock?: string }>;
  trustedVerifiers?: string[];                         // on-chain IPQVerifier addresses you trust
  devnetPort?: number;
}

export function loadConfig(path = process.env.QUBIX_CONFIG ?? 'qubix.config.json'): QubixConfig {
  const p = resolve(path);
  if (!existsSync(p)) return {};
  const cfg = JSON.parse(readFileSync(p, 'utf8')) as QubixConfig;
  if (cfg.registry && !isAddress(cfg.registry)) throw new Error('config: registry is not an address');
  return cfg;
}

const envKey = (key: string) => key.toUpperCase().replace(/-/g, '_');

export function getNetworks(set: NetworkSet, cfg: QubixConfig = loadConfig()): Network[] {
  const port = cfg.devnetPort ?? Number(process.env.QUBIX_DEVNET_PORT ?? DEVNET_PORT);
  const defs = set === 'mainnet' ? MAINNETS : set === 'testnet' ? TESTNETS : devnetDefs(port);
  const defaultRegistry = set === 'devnet' ? DEVNET_REGISTRY : (process.env.QUBIX_REGISTRY ?? cfg.registry);
  return defs.map(d => {
    const o = cfg.networks?.[d.key] ?? {};
    const registry = process.env[`QUBIX_REGISTRY_${envKey(d.key)}`] ?? o.registry ?? defaultRegistry;
    return {
      ...d,
      rpc: process.env[`QUBIX_RPC_${envKey(d.key)}`] ?? o.rpc ?? d.rpc,
      registry: registry ? checksumAddress(registry) : undefined,
      fromBlock: o.fromBlock ?? process.env[`QUBIX_FROM_BLOCK_${envKey(d.key)}`] ?? (set === 'devnet' ? '0x0' : 'earliest'),
    };
  });
}

export function findNetwork(keyOrChainId: string, sets: NetworkSet[] = ['mainnet', 'testnet', 'devnet'], cfg?: QubixConfig): Network | undefined {
  for (const s of sets) {
    const n = getNetworks(s, cfg).find(x => x.key === keyOrChainId || String(x.chainId) === keyOrChainId);
    if (n) return n;
  }
  return undefined;
}
