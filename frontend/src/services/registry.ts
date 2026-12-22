/**
 * On-chain Q-Mail identity registry client (Sepolia by default).
 * Reads are public. Writes are sent from the user's browser wallet; the server
 * only supplies its EIP-191 authorisation proof, so a server cannot squat names
 * in another server's namespace. Wallet signatures are secp256k1, not
 * post-quantum.
 */
import {
  createPublicClient, createWalletClient, custom, http, defineChain,
  type Address, type Hex, type PublicClient,
} from 'viem';

export const REGISTRY_ABI = [
  {
    type: 'function', name: 'getRecord', stateMutability: 'view',
    inputs: [{ name: 'name', type: 'string' }, { name: 'server', type: 'string' }],
    outputs: [
      { name: 'owner', type: 'address' }, { name: 'keyBundleCid', type: 'string' },
      { name: 'serverListCid', type: 'string' }, { name: 'version', type: 'uint64' },
      { name: 'revoked', type: 'bool' },
    ],
  },
  {
    type: 'function', name: 'publish', stateMutability: 'nonpayable',
    inputs: [
      { name: 'name', type: 'string' }, { name: 'server', type: 'string' },
      { name: 'keyBundleCid', type: 'string' }, { name: 'serverListCid', type: 'string' },
      { name: 'version', type: 'uint64' }, { name: 'proof', type: 'bytes' },
    ],
    outputs: [],
  },
  {
    type: 'function', name: 'revoke', stateMutability: 'nonpayable',
    inputs: [{ name: 'name', type: 'string' }, { name: 'server', type: 'string' }],
    outputs: [],
  },
  {
    type: 'event', name: 'RecordUpdated', inputs: [
      { indexed: false, name: 'name', type: 'string' },
      { indexed: false, name: 'server', type: 'string' },
      { indexed: true, name: 'owner', type: 'address' },
      { indexed: false, name: 'keyBundleCid', type: 'string' },
      { indexed: false, name: 'serverListCid', type: 'string' },
      { indexed: false, name: 'version', type: 'uint64' },
    ],
  },
  {
    type: 'event', name: 'RecordRevoked', inputs: [
      { indexed: false, name: 'name', type: 'string' },
      { indexed: false, name: 'server', type: 'string' },
      { indexed: true, name: 'owner', type: 'address' },
    ],
  },
] as const;

export interface ChainRecord {
  owner: Address;
  keyBundleCid: string;
  serverListCid: string;
  version: number;
  revoked: boolean;
}

const env = import.meta.env as Record<string, string | undefined>;
export const REGISTRY_ADDRESS = (env.VITE_REGISTRY_ADDRESS || '') as Address | '';
export const REGISTRY_CHAIN_ID = Number(env.VITE_REGISTRY_CHAIN_ID || 11155111);
export const REGISTRY_RPC_URL = env.VITE_SEPOLIA_RPC_URL || 'https://ethereum-sepolia-rpc.publicnode.com';

const sepolia = defineChain({
  id: 11155111, name: 'Sepolia', nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
  rpcUrls: { default: { http: [REGISTRY_RPC_URL] } },
});

export const registryConfigured = () => /^0x[0-9a-fA-F]{40}$/.test(REGISTRY_ADDRESS);

let publicClient: PublicClient | null = null;
function client(): PublicClient {
  if (!publicClient) publicClient = createPublicClient({ chain: sepolia, transport: http(REGISTRY_RPC_URL) }) as PublicClient;
  return publicClient;
}

/** Returns null when no registry is configured, the call fails or there is no record. */
export async function lookupChainRecord(name: string, server: string): Promise<ChainRecord | null> {
  if (!registryConfigured()) return null;
  try {
    const r = await client().readContract({
      address: REGISTRY_ADDRESS as Address, abi: REGISTRY_ABI, functionName: 'getRecord',
      args: [name, server],
    }) as unknown as readonly [Address, string, string, bigint, boolean];
    if (!r[0] || r[0] === '0x0000000000000000000000000000000000000000') return null;
    return { owner: r[0], keyBundleCid: r[1], serverListCid: r[2], version: Number(r[3]), revoked: r[4] };
  } catch {
    return null;
  }
}

/** Publish/update the caller's record using the wallet in window.ethereum. */
export async function publishChainRecord(
  me: string, proof: { keyBundleCid: string; serverListCid: string; proof: Hex },
  version: number,
): Promise<Hex> {
  if (!registryConfigured()) throw new Error('No on-chain registry is configured');
  const provider = (window as unknown as { ethereum?: unknown }).ethereum;
  if (!provider) throw new Error('No browser wallet found (install MetaMask or another EIP-1193 wallet)');
  const [local, host] = me.split('@');
  const wallet = createWalletClient({ chain: sepolia, transport: custom(provider as never) });
  const [account] = await wallet.getAddresses();
  if (!account) throw new Error('Unlock a wallet account first');
  const hash = await wallet.writeContract({
    address: REGISTRY_ADDRESS as Address, abi: REGISTRY_ABI, functionName: 'publish',
    args: [local, host, proof.keyBundleCid, proof.serverListCid, BigInt(version), proof.proof],
    account,
  });
  return hash;
}
