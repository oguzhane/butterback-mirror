use std::{fmt::Display, path::Path, str::FromStr};

use tokio::io::AsyncRead;

pub trait BackupSource: AsyncRead {}
pub trait BackupSink: AsyncRead {}

#[derive(Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub enum BackupJobKind {
    Full,
    Incremental { parent: String },
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Inventory {
    pub inventory: Vec<(ArchiveDescription, JobDescription)>,
}

impl Inventory {
    pub fn write(&self, path: &Path) -> anyhow::Result<()> {
        let f = std::fs::File::create(path)?;
        serde_yaml::to_writer(f, self)?;
        Ok(())
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let f = std::fs::File::open(path)?;
        Ok(serde_yaml::from_reader(f)?)
    }
}

#[derive(Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ArchiveDescription {
    pub archive_id: String,
    pub description: String,
    pub date: chrono::DateTime<chrono::Utc>,
    pub metadata: String,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct JobDescription {
    pub volume: String,
    pub kind: BackupJobKind,
}

impl FromStr for JobDescription {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        const SEP: &str = "JSON::";
        let start_pos = s
            .find(SEP)
            .ok_or_else(|| anyhow::format_err!("No --- separator in description"))?;
        let (_preamble, yaml) = s.split_at(start_pos + SEP.len());
        Ok(serde_yaml::from_str(yaml)?)
    }
}

impl Display for JobDescription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Butterback backup - JSON::")?;
        let s = serde_json::to_string(self).map_err(|_e| std::fmt::Error)?;
        f.write_str(&s)?;

        Ok(())
    }
}

#[async_trait::async_trait]
pub trait CloudTarget {
    type UploadJob;
    async fn initiate_upload_job(
        &self,
        description: JobDescription,
    ) -> anyhow::Result<Self::UploadJob>;

    async fn inventory(&self) -> anyhow::Result<Inventory>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ser_de_description() {
        let full_descr = JobDescription {
            kind: BackupJobKind::Full,
            volume: "/foo/bar".into(),
        };
        let incr_descr = JobDescription {
            kind: BackupJobKind::Incremental {
                parent: "Some Id from Amazon".into(),
            },
            volume: "/foo/bar".into(),
        };

        for item in &[full_descr, incr_descr] {
            let s = item.to_string();
            let deser: JobDescription = s.parse().unwrap();
            assert_eq!(&deser, item);
        }
    }
}
