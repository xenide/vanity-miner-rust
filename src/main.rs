use clap::Parser;
use rayon::prelude::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tiny_keccak::{Hasher, Keccak};

/// SUB_ZERO vanity address miner (CREATE3 pattern)
///
/// The salt/id structure is: [owner_address (20 bytes)][variable (12 bytes)]
/// Only the last 12 bytes can be varied during mining.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Wallet address that will own the salt (required)
    #[arg(short, long)]
    owner: String,

    /// Number of leading zero bytes required (e.g., 6 for 0x000000000000...)
    #[arg(short, long, default_value_t = 6)]
    zeros: u8,

    /// Number of threads (defaults to all cores)
    #[arg(short, long)]
    threads: Option<usize>,

    /// Starting suffix (hex, 12 bytes max, optional)
    #[arg(short, long)]
    start: Option<String>,
}

// SUB_ZERO contract address
const SUB_ZERO: [u8; 20] = hex_literal::hex!("000000000000b361194cfe6312EE3210d53C15AA");

// DEPLOY_PROXY_INITHASH from SUB_ZERO
const DEPLOY_PROXY_INITHASH: [u8; 32] =
    hex_literal::hex!("1decbcf04b355d500cbc3bd83c892545b4df34bd5b2c9d91b9f7f8165e2095c3");

// Pre-computed prefix for CREATE2: 0xff || SUB_ZERO || ... || DEPLOY_PROXY_INITHASH
// We only need to fill in the salt (bytes 21-53)
const CREATE2_PREFIX: [u8; 21] = {
    let mut arr = [0u8; 21];
    arr[0] = 0xff;
    arr[1] = SUB_ZERO[0]; arr[2] = SUB_ZERO[1]; arr[3] = SUB_ZERO[2]; arr[4] = SUB_ZERO[3];
    arr[5] = SUB_ZERO[4]; arr[6] = SUB_ZERO[5]; arr[7] = SUB_ZERO[6]; arr[8] = SUB_ZERO[7];
    arr[9] = SUB_ZERO[8]; arr[10] = SUB_ZERO[9]; arr[11] = SUB_ZERO[10]; arr[12] = SUB_ZERO[11];
    arr[13] = SUB_ZERO[12]; arr[14] = SUB_ZERO[13]; arr[15] = SUB_ZERO[14]; arr[16] = SUB_ZERO[15];
    arr[17] = SUB_ZERO[16]; arr[18] = SUB_ZERO[17]; arr[19] = SUB_ZERO[18]; arr[20] = SUB_ZERO[19];
    arr
};

#[inline(always)]
fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut output = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut output);
    output
}

/// Compute CREATE2 address: keccak256(0xff || deployer || salt || init_code_hash)[12:]
#[inline(always)]
fn create2_address(salt: &[u8; 32]) -> [u8; 20] {
    let mut input = [0u8; 85];
    input[..21].copy_from_slice(&CREATE2_PREFIX);
    input[21..53].copy_from_slice(salt);
    input[53..85].copy_from_slice(&DEPLOY_PROXY_INITHASH);

    let hash = keccak256(&input);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..]);
    addr
}

/// Compute CREATE address for nonces 1-128 (optimized hot path)
/// RLP for nonces 1-127: [0xd6, 0x94, sender (20 bytes), nonce (1 byte)]
/// RLP for nonce 128: [0xd7, 0x94, sender (20 bytes), 0x81, 0x80]
#[inline(always)]
fn create_address_fast(sender: &[u8; 20], nonce: u8) -> [u8; 20] {
    let hash = if nonce <= 127 {
        // Nonces 1-127: RLP list of 22 bytes
        let mut input = [0u8; 23];
        input[0] = 0xd6;
        input[1] = 0x94;
        input[2..22].copy_from_slice(sender);
        input[22] = nonce;
        keccak256(&input)
    } else {
        // Nonces 128-255: RLP list of 23 bytes
        let mut input = [0u8; 24];
        input[0] = 0xd7;
        input[1] = 0x94;
        input[2..22].copy_from_slice(sender);
        input[22] = 0x81;
        input[23] = nonce;
        keccak256(&input)
    };

    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..]);
    addr
}

/// Check leading zeros without branching per byte
#[inline(always)]
fn has_leading_zeros(addr: &[u8; 20], num_bytes: usize) -> bool {
    match num_bytes {
        1 => addr[0] == 0,
        2 => addr[0] == 0 && addr[1] == 0,
        3 => addr[0] == 0 && addr[1] == 0 && addr[2] == 0,
        4 => u32::from_be_bytes([addr[0], addr[1], addr[2], addr[3]]) == 0,
        5 => u32::from_be_bytes([addr[0], addr[1], addr[2], addr[3]]) == 0 && addr[4] == 0,
        6 => u32::from_be_bytes([addr[0], addr[1], addr[2], addr[3]]) == 0
            && addr[4] == 0 && addr[5] == 0,
        7 => u32::from_be_bytes([addr[0], addr[1], addr[2], addr[3]]) == 0
            && addr[4] == 0 && addr[5] == 0 && addr[6] == 0,
        8 => u64::from_be_bytes([addr[0], addr[1], addr[2], addr[3], addr[4], addr[5], addr[6], addr[7]]) == 0,
        _ => addr[..num_bytes].iter().all(|&b| b == 0),
    }
}

/// Mine a range of salt suffixes (last 12 bytes)
/// Salt structure: [owner (20 bytes)][suffix (12 bytes)]
fn mine_range(
    start_suffix: u128,
    range_size: u64,
    owner: &[u8; 20],
    required_zeros: usize,
    found: &AtomicBool,
    counter: &AtomicU64,
) -> Option<([u8; 32], u8, [u8; 20])> {
    let mut salt = [0u8; 32];
    salt[..20].copy_from_slice(owner);

    let mut local_count = 0u64;

    for i in 0..range_size {
        if i % 1000 == 0 && found.load(Ordering::Relaxed) {
            return None;
        }

        // Only vary the last 12 bytes (96 bits)
        let suffix = start_suffix.wrapping_add(i as u128);
        let suffix_bytes = suffix.to_be_bytes();
        salt[20..32].copy_from_slice(&suffix_bytes[4..]); // Take last 12 bytes

        // Compute CREATE2 address ONCE per salt
        let deploy_proxy = create2_address(&salt);

        // Then iterate nonces (CREATE uses nonce+1, so actual nonces are 1-256)
        for nonce in 0u8..=255 {
            // nonce+1 for actual deployment nonce (1-256)
            let actual_nonce = nonce.wrapping_add(1);
            let addr = create_address_fast(&deploy_proxy, actual_nonce);

            if has_leading_zeros(&addr, required_zeros) {
                // Update counter before returning
                counter.fetch_add(local_count + (nonce as u64) + 1, Ordering::Relaxed);
                found.store(true, Ordering::Relaxed);
                return Some((salt, nonce, addr));
            }
        }

        local_count += 256;

        // Batch counter updates every 100 salts
        if local_count >= 25600 {
            counter.fetch_add(local_count, Ordering::Relaxed);
            local_count = 0;
        }
    }

    // Final counter update
    if local_count > 0 {
        counter.fetch_add(local_count, Ordering::Relaxed);
    }
    None
}

fn main() {
    let args = Args::parse();

    // Parse owner address
    let owner_hex = args.owner.trim_start_matches("0x");
    if owner_hex.len() != 40 {
        eprintln!("Error: Owner address must be 20 bytes (40 hex chars)");
        std::process::exit(1);
    }
    let owner_bytes = hex::decode(owner_hex).expect("Invalid owner address hex");
    let mut owner = [0u8; 20];
    owner.copy_from_slice(&owner_bytes);

    if let Some(threads) = args.threads {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build_global()
            .unwrap();
    }

    let num_threads = rayon::current_num_threads();
    println!("SUB_ZERO Vanity Address Miner (CREATE3)");
    println!("========================================");
    println!("Owner address: 0x{}", hex::encode(&owner));
    println!("Looking for {} leading zero bytes", args.zeros);
    println!("Using {} threads", num_threads);
    println!();
    println!("Salt structure: [owner (20 bytes)][variable (12 bytes)]");
    println!();

    // Starting suffix (12 bytes = 96 bits)
    let start_suffix: u128 = if let Some(start) = args.start {
        let bytes = hex::decode(start.trim_start_matches("0x")).expect("Invalid start hex");
        let mut suffix = [0u8; 16];
        let offset = 16 - bytes.len().min(12);
        suffix[offset..offset + bytes.len().min(12)].copy_from_slice(&bytes[..bytes.len().min(12)]);
        u128::from_be_bytes(suffix)
    } else {
        // Random starting point
        let random_bytes: [u8; 12] = rand::random();
        let mut suffix = [0u8; 16];
        suffix[4..].copy_from_slice(&random_bytes);
        u128::from_be_bytes(suffix)
    };

    println!("Starting suffix: 0x{:024x}", start_suffix & 0xFFFFFFFFFFFFFFFFFFFFFFFFu128);
    println!();

    let found = Arc::new(AtomicBool::new(false));
    let counter = Arc::new(AtomicU64::new(0));
    let start_time = Instant::now();

    // Spawn a thread to print progress
    let counter_clone = counter.clone();
    let found_clone = found.clone();
    std::thread::spawn(move || {
        let mut last_count = 0u64;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(5));
            if found_clone.load(Ordering::Relaxed) {
                break;
            }
            let count = counter_clone.load(Ordering::Relaxed);
            let elapsed = start_time.elapsed().as_secs_f64();
            let rate = count as f64 / elapsed;
            let delta = count - last_count;
            last_count = count;
            println!(
                "Checked {:>12} combinations | Rate: {:.2}M/s | Recent: {:.2}M/5s",
                count,
                rate / 1_000_000.0,
                delta as f64 / 5_000_000.0
            );
        }
    });

    let batch_size = 10_000u64;
    let mut batch_start = 0u64;

    loop {
        let results: Vec<_> = (0..num_threads)
            .into_par_iter()
            .filter_map(|i| {
                let suffix_start = start_suffix.wrapping_add((batch_start + (i as u64) * batch_size) as u128);
                mine_range(
                    suffix_start,
                    batch_size,
                    &owner,
                    args.zeros as usize,
                    &found,
                    &counter,
                )
            })
            .collect();

        if let Some((salt, nonce, addr)) = results.into_iter().next() {
            let elapsed = start_time.elapsed();
            let count = counter.load(Ordering::Relaxed);

            println!();
            println!("============================================");
            println!("FOUND!");
            println!("============================================");
            println!("DEPLOY_TOKEN_ID    = 0x{}", hex::encode(salt));
            println!("DEPLOY_TOKEN_NONCE = {}", nonce);
            println!("Vanity Address     = 0x{}", hex::encode(addr));
            println!();
            println!("Verify owner: 0x{} (first 20 bytes of salt)", hex::encode(&salt[..20]));
            println!();
            println!(
                "Time: {:.2}s | Checked: {} | Rate: {:.2}M/s",
                elapsed.as_secs_f64(),
                count,
                count as f64 / elapsed.as_secs_f64() / 1_000_000.0
            );
            break;
        }

        batch_start += (num_threads as u64) * batch_size;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compute_address(salt: &[u8; 32], nonce: u8) -> [u8; 20] {
        let deploy_proxy = create2_address(salt);
        create_address_fast(&deploy_proxy, nonce.wrapping_add(1))
    }

    #[test]
    fn test_known_address() {
        let salt: [u8; 32] =
            hex_literal::hex!("2c8b14a270eb080c2662a12936bb6b2babf15bf844404871a2914f010e487329");
        let nonce: u8 = 28;
        let addr = compute_address(&salt, nonce);
        let expected: [u8; 20] = hex_literal::hex!("000000000000a0220e791bae32b16c0406980c42");
        assert_eq!(
            addr, expected,
            "Address mismatch!\nGot:      0x{}\nExpected: 0x{}",
            hex::encode(addr),
            hex::encode(expected)
        );
    }

    #[test]
    fn test_salt_owner() {
        let salt: [u8; 32] =
            hex_literal::hex!("2c8b14a270eb080c2662a12936bb6b2babf15bf844404871a2914f010e487329");
        let owner = &salt[..20];
        assert_eq!(
            hex::encode(owner),
            "2c8b14a270eb080c2662a12936bb6b2babf15bf8"
        );
    }

    #[test]
    fn test_salt_structure() {
        let owner = hex_literal::hex!("2508b97B8041960ccA8AaBC7662F07EC8e285F6d");
        let suffix: u128 = 0x123456789abc;

        let mut salt = [0u8; 32];
        salt[..20].copy_from_slice(&owner);
        let suffix_bytes = suffix.to_be_bytes();
        salt[20..32].copy_from_slice(&suffix_bytes[4..]);

        assert_eq!(&salt[..20], &owner);
        assert_eq!(hex::encode(&salt[20..]), "000000000000123456789abc");
    }

    #[test]
    fn test_leading_zeros() {
        let addr4: [u8; 20] = hex_literal::hex!("00000000277b116daf3070e417a56b0272260d37");
        let addr6: [u8; 20] = hex_literal::hex!("000000000000a0220e791bae32b16c0406980c42");

        assert!(has_leading_zeros(&addr4, 4));
        assert!(!has_leading_zeros(&addr4, 5));

        assert!(has_leading_zeros(&addr6, 6));
        assert!(!has_leading_zeros(&addr6, 7));
    }
}
