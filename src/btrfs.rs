use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitStatus;
use std::process::Stdio;
use std::task::Poll;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

#[derive(thiserror::Error, Debug)]
pub enum BtrfsError {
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
    pub fn from_snapshot(subvolume: PathBuf) -> Result<Self, BtrfsError> {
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
                Poll::Ready(Err(BtrfsError::Unknown(status).into()))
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

pub struct BtrfsSubvolumeWriteJob {
    btrfs_receive_command: Child,
    btrfs_receive_stdin: ChildStdin,
}

impl BtrfsSubvolumeWriteJob {
    /// Create a BtrfsSubvolumeWriteJob to a new subvolume.
    pub fn write_to_subvolume(subvolume: &Path) -> Result<Self, BtrfsError> {
        let mut cmd = Command::new("btrfs")
            .arg("receive")
            .arg("-q") // quiet
            .stdin(Stdio::piped())
            .arg(subvolume)
            .spawn()?;

        let stdin = cmd.stdin.take().expect("piped stdin");

        Ok(Self {
            btrfs_receive_command: cmd,
            btrfs_receive_stdin: stdin,
        })
    }
}

impl AsyncWrite for BtrfsSubvolumeWriteJob {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        if let Poll::Ready(Err(e)) = self.poll_ok(cx) {
            return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, e)));
        }
        Pin::new(&mut self.btrfs_receive_stdin).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        if let Poll::Ready(Err(e)) = self.poll_ok(cx) {
            return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, e)));
        }
        Pin::new(&mut self.btrfs_receive_stdin).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.btrfs_receive_stdin).poll_shutdown(cx)
    }
}

impl BtrfsSubvolumeWriteJob {
    fn poll_ok(&mut self, _ctx: &mut std::task::Context<'_>) -> Poll<anyhow::Result<()>> {
        match self.btrfs_receive_command.try_wait() {
            Ok(Some(status)) if !status.success() => {
                // Process exited. Badly.
                Poll::Ready(Err(BtrfsError::Unknown(status).into()))
            }
            Ok(Some(_status)) => Poll::Ready(Ok(())),
            Ok(None) => Poll::Pending,
            Err(e) => Poll::Ready(Err(e.into())),
        }
    }

    pub async fn close(mut self) -> anyhow::Result<()> {
        use tokio::io::AsyncWriteExt;
        self.flush().await?;
        drop(self.btrfs_receive_stdin);

        let status = self.btrfs_receive_command.wait().await?;
        if !status.success() {
            // Process exited. Badly.
            Err(BtrfsError::Unknown(status).into())
        } else {
            Ok(())
        }
    }
}

impl crate::backup::BackupSink for BtrfsSubvolumeWriteJob {}
