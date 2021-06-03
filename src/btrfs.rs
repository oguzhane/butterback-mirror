use std::path::PathBuf;
use std::pin::Pin;
use std::process::ExitStatus;
use std::process::Stdio;
use std::task::Poll;
use tokio::io::AsyncRead;
use tokio::process::{Child, ChildStdout, Command};

#[derive(thiserror::Error, Debug)]
pub enum BtrfsReadError {
    #[error("IO error")]
    IoError(#[from] std::io::Error),
    #[error("Unknown btrfs read error (btrfs return status {0})")]
    Unknown(ExitStatus),
}

pub struct BtrfsSubvolumeReadJob {
    btrfs_send_command: Child,
    btrfs_send_stdout: ChildStdout,
}

impl BtrfsSubvolumeReadJob {
    /// Create a BtrfsSubvolumeReadJob from a read-only subvolume.
    pub fn from_snapshot(subvolume: PathBuf) -> Result<Self, BtrfsReadError> {
        let mut cmd = Command::new("btrfs")
            .arg("send")
            .arg("-q") // quiet
            .stdout(Stdio::piped())
            .arg(subvolume)
            .spawn()?;

        let stdout = cmd.stdout.take().expect("piped stdout");

        Ok(Self {
            btrfs_send_command: cmd,
            btrfs_send_stdout: stdout,
        })
    }
}

impl AsyncRead for BtrfsSubvolumeReadJob {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Poll::Ready(Err(e)) = self.poll_ok(cx) {
            return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, e)));
        }
        AsyncRead::poll_read(Pin::new(&mut self.btrfs_send_stdout), cx, buf)
    }
}

impl BtrfsSubvolumeReadJob {
    fn poll_ok(&mut self, _ctx: &mut std::task::Context<'_>) -> Poll<anyhow::Result<()>> {
        match self.btrfs_send_command.try_wait() {
            Ok(Some(status)) if !status.success() => {
                // Process exited. Badly.
                Poll::Ready(Err(BtrfsReadError::Unknown(status).into()))
            }
            Ok(Some(_status)) => Poll::Ready(Ok(())),
            Ok(None) => Poll::Pending,
            Err(e) => Poll::Ready(Err(e.into())),
        }
    }
}

impl crate::backup::BackupSource for BtrfsSubvolumeReadJob {}

impl Drop for BtrfsSubvolumeReadJob {
    fn drop(&mut self) {
        // Best effort kill
        self.btrfs_send_command.start_kill().ok();
    }
}
