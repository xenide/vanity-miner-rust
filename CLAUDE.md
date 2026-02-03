# vanity-miner-rust

## Build commands

- Build: `cargo build --release`
- Test: `cargo test`
- Run: `cargo run --release -- --owner <ADDRESS> --zeros <N>`

## Project context

Rust binary for mining vanity Ethereum addresses via the CREATE3 (CREATE2 + CREATE) pattern, built for use with [sub-zero-contracts](https://github.com/Philogy/sub-zero-contracts). This is a performance-critical brute-force tool — the hot path computes millions of keccak256 hashes per second.

## Code style

- Use `#[inline(always)]` on hot-path functions.
- Pre-allocate buffers and reuse them via `MinerContext` — avoid heap allocations in the mining loop.
- Prefer `copy_from_slice` over iterators for byte manipulation.
- The `has_leading_zeros` function uses match arms with word-sized comparisons to minimize branching.

## Key constants

These are fixed on-chain contract addresses/hashes, not secrets:

- `SUB_ZERO`: `0x000000000000b361194cfe6312EE3210d53C15AA`
- `DEPLOY_PROXY_INITHASH`: `0x1decbcf04b355d500cbc3bd83c892545b4df34bd5b2c9d91b9f7f8165e2095c3`
