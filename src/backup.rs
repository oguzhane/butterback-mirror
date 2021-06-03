use tokio::io::AsyncRead;

pub trait BackupSource: AsyncRead {}
