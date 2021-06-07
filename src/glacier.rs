use rusoto_core::Region;
use rusoto_glacier::{AbortMultipartUploadInput, Glacier};
use rusoto_glacier::{CompleteMultipartUploadInput, GlacierClient, UploadMultipartPartInput};

use crate::backup::{CloudTarget, JobDescription};

// 128MB chunks
const CHUNK_SIZE: usize = 128 * 1024 * 1024;

pub struct GlacierVault {
    account_id: String,
    vault_name: String,
    region: Region,
}

impl GlacierVault {
    pub fn vault(region: Region, name: String) -> Self {
        GlacierVault {
            account_id: "-".to_string(),
            vault_name: name,
            region,
        }
    }
}

#[async_trait::async_trait]
impl CloudTarget for GlacierVault {
    type UploadJob = GlacierUploadJob;
    async fn initiate_upload_job(
        &self,
        description: JobDescription,
    ) -> anyhow::Result<Self::UploadJob> {
        let request = rusoto_glacier::InitiateMultipartUploadInput {
            account_id: "-".into(),
            archive_description: Some(description.to_string()),
            part_size: Some(format!("{}", CHUNK_SIZE)),
            vault_name: self.vault_name.clone(),
        };

        let client = GlacierClient::new(self.region.clone());
        let mp_response = client.initiate_multipart_upload(request).await.unwrap();

        Ok(GlacierUploadJob {
            client,
            account_id: self.account_id.clone(),
            upload_id: mp_response
                .upload_id
                .ok_or_else(|| anyhow::format_err!("Malformed response, no upload id returned"))?,
            vault_name: self.vault_name.clone(),
            block: Vec::with_capacity(CHUNK_SIZE),
            complete_checksum: Default::default(),
            total_uploaded: 0,
        })
    }
}

#[must_use = "Either call finalize() or clean_up()"]
pub struct GlacierUploadJob {
    client: GlacierClient,
    account_id: String,
    upload_id: String,
    vault_name: String,

    block: Vec<u8>,

    complete_checksum: StreamingTreeHasher,
    total_uploaded: usize,
}

impl GlacierUploadJob {
    pub async fn upload_block(&mut self) -> anyhow::Result<()> {
        self.complete_checksum.write(&self.block);

        let part = UploadMultipartPartInput {
            account_id: self.account_id.clone(),
            // XXX nice and inefficient.
            body: Some(bytes::Bytes::copy_from_slice(&self.block)),
            checksum: Some(tree_hash(&self.block)),
            range: Some(format!(
                "bytes {}-{}/*",
                self.total_uploaded,
                self.total_uploaded + self.block.len() - 1
            )),
            upload_id: self.upload_id.clone(),
            vault_name: self.vault_name.clone(),
        };
        // XXX retry this request when it fails.
        // https://github.com/rusoto/rusoto/issues/1686
        // Inspiration: https://github.com/swift-nav/esthri/blob/master/src/esthri/src/retry.rs
        let result = self.client.upload_multipart_part(part.clone()).await?;
        assert_eq!(
            result.checksum.as_deref().map(str::to_lowercase),
            part.checksum.as_deref().map(str::to_lowercase)
        );
        self.block.clear();

        Ok(())
    }

    pub async fn write(&mut self, mut b: &[u8]) -> anyhow::Result<()> {
        while !b.is_empty() {
            let take = std::cmp::min(b.len(), CHUNK_SIZE - self.block.len());
            self.block.extend(&b[..take]);
            b = &b[take..];
            if self.block.len() == CHUNK_SIZE {
                self.upload_block().await?;
            }
            self.total_uploaded += take;
        }
        Ok(())
    }

    pub async fn clean_up(self) -> anyhow::Result<()> {
        let command = AbortMultipartUploadInput {
            account_id: "-".into(),
            upload_id: self.upload_id.clone(),
            vault_name: self.vault_name.clone(),
        };
        let result = self.client.abort_multipart_upload(command).await.unwrap();
        println!("{:?}", result);

        Ok(())
    }

    pub async fn finalize(mut self) -> anyhow::Result<()> {
        if !self.block.is_empty() {
            self.upload_block().await?;
        }

        let command = CompleteMultipartUploadInput {
            checksum: Some(self.complete_checksum.finalize()),
            account_id: "-".into(),
            archive_size: Some(format!("{}", self.total_uploaded)),
            upload_id: self.upload_id.clone(),
            vault_name: self.vault_name.clone(),
        };
        let result = self
            .client
            .complete_multipart_upload(command)
            .await
            .unwrap();
        println!("{:?}", result);

        Ok(())
    }
}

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
