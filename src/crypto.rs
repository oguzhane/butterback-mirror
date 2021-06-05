mod asymmetric;
mod streaming;

pub use asymmetric::*;
pub use streaming::*;

pub fn tree_hash(input_bytes: &[u8]) -> String {
    let mut hasher = StreamingTreeHasher::default();
    hasher.write(input_bytes);
    hasher.finalize()
}

pub struct StreamingTreeHasher {
    next_hash: sha2::Sha256,
    current_content_len: usize,
    leaves: Vec<[u8; 32]>,
}

impl Default for StreamingTreeHasher {
    fn default() -> Self {
        use sha2::Digest;
        StreamingTreeHasher {
            next_hash: sha2::Sha256::new(),
            current_content_len: 0,
            leaves: Vec::new(),
        }
    }
}

impl StreamingTreeHasher {
    pub fn finalize(mut self) -> String {
        use sha2::Digest;
        let mut hasher = self.next_hash;
        if self.current_content_len != 0 || self.leaves.is_empty() {
            self.leaves.push(hasher.finalize_reset().into());
        }

        let mut hashes = self.leaves;

        while hashes.len() != 1 {
            let mut next_hashes = Vec::new();

            for pair in hashes.chunks(2) {
                hasher.update(pair[0]);
                if pair.len() == 2 {
                    hasher.update(pair[1]);
                }
                next_hashes.push(hasher.finalize_reset().into());
            }

            hashes = next_hashes;
        }

        hex::encode(hashes[0])
    }

    pub fn write(&mut self, mut bytes: &[u8]) {
        use sha2::Digest;
        while !bytes.is_empty() {
            const CHUNK: usize = 1024 * 1024;
            let take = std::cmp::min(bytes.len(), CHUNK - self.current_content_len);
            self.next_hash.update(&bytes[..take]);
            bytes = &bytes[take..];
            self.current_content_len += take;

            if self.current_content_len == CHUNK {
                // squeeze and reset
                let hash = self.next_hash.finalize_reset();
                self.current_content_len = 0;
                self.leaves.push(hash.into());
            }
        }
    }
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
