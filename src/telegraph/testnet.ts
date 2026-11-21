// Verified November 21 against the official address page and live chain.
// Receiver drift must fail closed; never trust an arbitrary 402 destination.
export const TESTNET = {
  chainId: 11155111,
  network: 'eip155:11155111',
  node: 'https://devnode.telegraphprotocol.com',
  rpc: 'https://ethereum-sepolia-rpc.publicnode.com',
  diamond: '0x72a70e949362670Bf8bceAd24eFC5b8f950aa08b',
  usdc: '0xcc194e1a843B658526D0D5C431f670028582Ae17',
  intent: 'SECURITY_REVIEW_GENERAL',
  maxCallUusdc: 50_000n,
} as const;
