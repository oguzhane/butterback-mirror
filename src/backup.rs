use tokio::io::AsyncRead;

pub trait BackupSource: AsyncRead {}
pub trait BackupSink: AsyncRead {}
