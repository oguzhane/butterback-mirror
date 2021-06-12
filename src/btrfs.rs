use std::collections::VecDeque;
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
    #[error("Supplied argument is not a readable btrfs subvolume (missing permissions?)")]
    NotASubvolume(PathBuf),
}

pub struct BtrfsBackupPlanner {
    root: PathBuf,
    btrfs_prefix: String,
}

impl BtrfsBackupPlanner {
    pub async fn for_subvolume(subvolume: PathBuf) -> Result<BtrfsBackupPlanner, BtrfsError> {
        let result = Command::new("btrfs")
            .arg("subvolume")
            .arg("show")
            .arg(&subvolume)
            .output()
            .await?;
        if !result.status.success() {
            return Err(BtrfsError::NotASubvolume(subvolume));
        }

        let name_regex = regex::Regex::new(r"(?m)^\s*Name:\s*(\S+)\s*$").unwrap();
        let btrfs_prefix = name_regex
            .captures(std::str::from_utf8(&result.stdout).expect("UTF-8 output from btrfs"))
            .unwrap()[1]
            .to_string();

        log::info!("BTRFS volume name: `{}`", btrfs_prefix);

        Ok(Self {
            root: subvolume,
            btrfs_prefix,
        })
    }

    /// Returns
    pub async fn plan(self) -> Result<BtrfsBackupPlan, BtrfsError> {
        let mut to_snapshot = vec![];
        let mut to_recurse = VecDeque::from(vec![self]);

        while let Some(Self {
            root: subvol,
            btrfs_prefix,
        }) = to_recurse.pop_front()
        {
            to_snapshot.push(subvol.clone());
            // Get all recursive subvolumes
            let result = Command::new("btrfs")
                .arg("subvolume")
                .arg("list")
                .arg("-o") // only at this path
                .arg(&subvol)
                .output()
                .await?;
            if !result.status.success() {
                log::error!("BTRFS error {}", String::from_utf8_lossy(&result.stdout));
                return Err(BtrfsError::Unknown(result.status));
            }
            // ID 23145 gen 640966 top level 20106 path peertube-storage/.snapshot-20210611_
            let parser = regex::Regex::new(
            r"^\s*ID\s+(?P<id>\d+)\s+gen\s+(?P<gen>\d+)\s+top level\s+(?P<toplevel>\d+)\s+path\s+(?P<path>\S+)\s*$",
        )
        .unwrap();
            for line in std::str::from_utf8(&result.stdout).expect("UTF-8").lines() {
                log::trace!("BTRFS output {}", line);
                let cap = parser.captures(&line).expect("btrfs output");
                let sub = cap.name("path").unwrap().as_str();
                let path = Path::new(sub);
                let path = path.strip_prefix(&btrfs_prefix).expect("subvolume prefix");
                let sub = subvol.join(path);
                log::info!("Recursively found subvolume: {}", sub.display());

                let mut planner = Self::for_subvolume(sub.to_owned()).await?;
                planner.btrfs_prefix = btrfs_prefix.to_string() + "/" + &planner.btrfs_prefix;
                to_recurse.push_back(planner);
            }
        }
        // btrfs subvolume list -ro /var/www/peertube/storage/
        Ok(BtrfsBackupPlan { to_snapshot })
    }
}

pub struct BtrfsBackupPlan {
    /// A vector of subvolumes at PathBuf that should be recursively pseudo-snapshotted.
    to_snapshot: Vec<PathBuf>,
}

impl BtrfsBackupPlan {
    /// Exclude certain path prefix from recursive cloning.
    ///
    /// This is useful for instance to exclude the `.butterback` snapshots.
    pub fn exclude(&mut self, prefix: &Path) -> bool {
        let l = self.to_snapshot.len();
        log::trace!("Pre-trim: {:?}", self.to_snapshot);
        self.to_snapshot.retain(|x| !x.starts_with(prefix));
        log::trace!("Post-trim: {:?}", self.to_snapshot);
        l != self.to_snapshot.len()
    }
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
