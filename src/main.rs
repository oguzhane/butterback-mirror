use anyhow::Result;
use rusoto_core::Region;
use rusoto_glacier::{CompleteMultipartUploadInput, GlacierClient, UploadMultipartPartInput};
use std::path::PathBuf;
use structopt::StructOpt;

// 128MB chunks
const CHUNK_SIZE: usize = 128 * 1024 * 1024;

pub mod backup;
pub mod btrfs;
pub mod crypto;

#[derive(Debug, StructOpt)]
pub enum Opt {
    Backup(BackupCommand),
    Restore,
    KeyGen(KeyGenCommand),
}

#[derive(Debug, structopt::StructOpt)]
pub struct KeyGenCommand {
    /// The path where to store the key material.
    ///
    /// Will generate `path.priv` and `path.pub`, and as such by default generates `butterback.priv` and `butterback.pub`
    #[structopt(short, long, default_value = "butterback")]
    pub path: PathBuf,

    /// Overwrite existing key material.
    #[structopt(short, long)]
    pub force: bool,
}

#[derive(Debug, structopt::StructOpt, PartialEq, Eq)]
pub enum BackupMode {
    Full,
    Incremental,
}

#[derive(Debug, structopt::StructOpt)]
pub struct BackupCommand {
    /// Whether to send incremental backup or not.
    #[structopt(subcommand)]
    pub mode: BackupMode,

    /// The path to the subvolume
    #[structopt(short, long)]
    pub subvolume: PathBuf,

    /// The path to the public key that should encrypt this backup
    #[structopt(short, long)]
    pub key: PathBuf,

    /// Name of the Glacier Vault to upload to
    #[structopt(short, long)]
    pub vault: String,

    /// The path to where `butterback` should make volume snapshots
    ///
    /// Defaults to `subvolume/.butterback/`
    #[structopt(short, long)]
    pub temp: Option<PathBuf>,

    /// The filepath where `butterback` may store its history to compute incremental backups
    ///
    /// Defaults to `subvolume/.butterback`
    #[structopt(short, long)]
    pub history: Option<PathBuf>,
}

impl KeyGenCommand {
    async fn run(self) -> Result<()> {
        let Self { path, force } = self;

        let (pubk, privk) = crypto::generate_keypair();
        let (pub_path, priv_path) = if let Some(ext) = path.extension() {
            let mut pub_ext = ext.to_owned();
            pub_ext.push(".pub");
            let mut priv_ext = ext.to_owned();
            priv_ext.push(".priv");
            (path.with_extension(pub_ext), path.with_extension(priv_ext))
        } else {
            (path.with_extension("pub"), path.with_extension("priv"))
        };

        anyhow::ensure!(
            force || (!pub_path.exists() && !priv_path.exists()),
            "Supply --force to overwrite existing keys."
        );
        pubk.write_to(&pub_path)?;
        privk.write_to(&priv_path)?;

        Ok(())
    }
}

impl BackupCommand {
    async fn run(self) -> Result<()> {
        let Self {
            subvolume,
            key,
            temp,
            vault,
            history,
            mode,
        } = self;

        // Connect to Glacier
        use rusoto_glacier::Glacier;
        let client = GlacierClient::new(Region::EuNorth1);
        let request = rusoto_glacier::InitiateMultipartUploadInput {
            account_id: "-".into(),
            archive_description: Some(format!("Butterback backup of {}", subvolume.display())),
            part_size: Some(format!("{}", CHUNK_SIZE)),
            vault_name: vault.clone(),
        };

        let mp_response = client.initiate_multipart_upload(request).await.unwrap();

        let key = crypto::PublicKey::load_from(&key)?;

        let read_job = btrfs::BtrfsSubvolumeReadJob::from_snapshot(subvolume)?;
        let mut encrypted_stream = crypto::BackupStreamSealer::from_source_and_key(read_job, &key);

        let mut part = UploadMultipartPartInput {
            account_id: "-".into(),
            body: None,
            checksum: None,
            range: None, // In order?!
            upload_id: mp_response.upload_id.clone().unwrap(),
            vault_name: vault.clone(),
        };

        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut total = 0;
        let mut total_checksum = crypto::StreamingTreeHasher::default();
        use tokio::io::AsyncReadExt;
        loop {
            let mut this_chunk = 0;
            loop {
                let read = encrypted_stream.read(&mut buf[this_chunk..]).await?;
                this_chunk += read;
                if this_chunk == CHUNK_SIZE || read == 0 {
                    break;
                }
            }
            total_checksum.write(&buf[..this_chunk]);
            // XXX nice and inefficient.
            part.body = Some(bytes::Bytes::copy_from_slice(&buf[..this_chunk]));
            part.range = Some(format!("bytes {}-{}/*", total, total + this_chunk - 1));
            part.checksum = Some(crypto::tree_hash(&buf[..this_chunk]));
            let result = client.upload_multipart_part(part.clone()).await.unwrap();
            assert_eq!(
                result.checksum.as_deref().map(str::to_lowercase),
                part.checksum.as_deref().map(str::to_lowercase)
            );
            total += this_chunk;
            println!("Uploaded {} MB", total / 1024 / 1024);

            if this_chunk != CHUNK_SIZE {
                break;
            }
        }

        println!("Finalizing archive.");
        let command = CompleteMultipartUploadInput {
            checksum: Some(total_checksum.finalize()),
            account_id: "-".into(),
            archive_size: Some(format!("{}", total)),
            upload_id: mp_response.upload_id.clone().unwrap(),
            vault_name: vault,
        };
        let result = client.complete_multipart_upload(command).await.unwrap();
        println!("{:?}", result);

        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    dotenv::dotenv().ok();
    let opt = Opt::from_args();
    match opt {
        Opt::Backup(cmd) => cmd.run().await?,
        Opt::Restore => todo!(),
        Opt::KeyGen(cmd) => cmd.run().await?,
    }
    Ok(())
}
