use std::fmt::Display;

use tokio::io::AsyncRead;

pub trait BackupSource: AsyncRead {}
pub trait BackupSink: AsyncRead {}

#[derive(Debug)]
pub struct JobDescription {}

impl Display for JobDescription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // XXX
        write!(f, "Butterback backup")
    }
}

#[async_trait::async_trait]
pub trait CloudTarget {
    type UploadJob;
    async fn initiate_upload_job(
        &self,
        description: JobDescription,
    ) -> anyhow::Result<Self::UploadJob>;
}
