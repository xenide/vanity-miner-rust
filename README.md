# vanity-miner-rust

SUB_ZERO vanity Ethereum address miner using the CREATE3 pattern. Built for use with [sub-zero-contracts](https://github.com/Philogy/sub-zero-contracts).

## How it works

This tool mines for Ethereum addresses with leading zero bytes by brute-forcing salt values through the CREATE3 deployment pattern:

1. **CREATE2** computes a deploy proxy address from `0xff || SUB_ZERO || salt || DEPLOY_PROXY_INITHASH`
2. **CREATE** computes the final deployed address from `RLP(deploy_proxy, nonce)`

The salt is structured as `[owner_address (20 bytes)][variable (12 bytes)]`. Only the last 12 bytes are varied during mining, while the owner prefix ensures the salt is tied to a specific wallet. For each salt, nonces 1-256 are checked against the deploy proxy, giving 256 address candidates per salt.

## Usage

```
vanity-miner --owner <ADDRESS> [--zeros <N>] [--threads <N>] [--start <HEX>]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--owner` | Wallet address that will own the salt (required) | - |
| `--zeros` | Number of leading zero bytes | 6 |
| `--threads` | Number of threads | all cores |
| `--start` | Starting suffix in hex (12 bytes max) | random |

### Example

```
cargo run --release -- --owner 0x2508b97B8041960ccA8AaBC7662F07EC8e285F6d --zeros 6
```

## Building

```
cargo build --release
```

The release profile is configured with aggressive optimizations: `opt-level = 3`, fat LTO, single codegen unit, and panic abort.

## Example output

```
SUB_ZERO Vanity Address Miner (CREATE3)
========================================
Owner address: 0x2c8b14a270eb080c2662a12936bb6b2babf15bf8
Looking for 6 leading zero bytes
Using 12 threads

Salt structure: [owner (20 bytes)][variable (12 bytes)]

Starting suffix: 0x44404871a2914f010e487329

============================================
FOUND!
============================================
DEPLOY_TOKEN_ID    = 0x2c8b14a270eb080c2662a12936bb6b2babf15bf844404871a2914f010e487329
DEPLOY_TOKEN_NONCE = 28
Vanity Address     = 0x000000000000a0220e791bae32b16c0406980c42
```
