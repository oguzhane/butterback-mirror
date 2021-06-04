mod asymmetric;
mod streaming;

pub use asymmetric::*;
pub use streaming::*;

pub fn tree_hash(input_bytes: &[u8]) -> String {
    use sha2::*;
    let mut hasher = Sha256::new();
    let mut hashes = Vec::new();

    // Leaf nodes
    for bytes in input_bytes.chunks(1024 * 1024) {
        hasher.update(bytes);
        hashes.push(hasher.finalize_reset());
    }

    if input_bytes.is_empty() {
        hashes.push(hasher.finalize_reset());
    }

    while hashes.len() != 1 {
        let mut next_hashes = Vec::new();

        for pair in hashes.chunks(2) {
            hasher.update(pair[0]);
            if pair.len() == 2 {
                hasher.update(pair[1]);
            }
            next_hashes.push(hasher.finalize_reset());
        }

        hashes = next_hashes;
    }

    hex::encode(hashes[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    use rand::RngCore;

    #[test]
    fn hash_uneven_block() {
        let lengths = [
            0,
            1,
            1024 * 1024 - 1,
            1024 * 1024,
            1024 * 1024 + 1,
            1024 * 1024 * 3,
        ];

        for n in &lengths {
            let mut inner = vec![0u8; *n];
            rand::thread_rng().fill_bytes(&mut inner);
            tree_hash(&inner);
            // XXX test vectors could be nice
        }
    }
}
