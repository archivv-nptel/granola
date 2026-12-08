fn main() {
    #[cfg(feature = "mini-dashboard")]
    mini_dashboard::setup_mini_dashboard().expect("Could not load the mini-dashboard assets");
}

#[cfg(feature = "mini-dashboard")]
mod mini_dashboard {
    use std::env;
    use std::fs;
    use std::io::Cursor;
    use std::path::PathBuf;

    use anyhow::{ensure, Context};
    use cargo_toml::Manifest;
    use sha1::{Digest, Sha1};
    use static_files::resource_dir;

    pub fn setup_mini_dashboard() -> anyhow::Result<()> {
        let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
        let manifest_path = manifest_dir.join("Cargo.toml");
        println!("cargo:rerun-if-changed={}", manifest_path.display());
        let manifest = Manifest::from_path(&manifest_path)?;
        let metadata = manifest
            .package
            .context("no package specified in Cargo.toml")?
            .metadata
            .context("no package metadata specified in Cargo.toml")?;
        let dashboard = &metadata["mini-dashboard"];
        let archive_path = manifest_dir.join(
            dashboard["assets-path"].as_str().context("no mini-dashboard assets-path specified")?,
        );
        println!("cargo:rerun-if-changed={}", archive_path.display());

        let expected_sha1 =
            dashboard["sha1"].as_str().context("no mini-dashboard SHA-1 specified")?;
        let archive = fs::read(&archive_path)
            .with_context(|| format!("could not read {}", archive_path.display()))?;
        let actual_sha1 = hex::encode(Sha1::digest(&archive));
        ensure!(
            actual_sha1 == expected_sha1,
            "vendored mini-dashboard SHA-1 mismatch: expected {expected_sha1}, got {actual_sha1}"
        );

        let dashboard_dir = PathBuf::from(env::var("OUT_DIR")?).join("mini-dashboard");
        if dashboard_dir.exists() {
            fs::remove_dir_all(&dashboard_dir)?;
        }
        fs::create_dir_all(&dashboard_dir)?;
        zip::ZipArchive::new(Cursor::new(archive))?.extract(&dashboard_dir)?;
        resource_dir(&dashboard_dir).build()?;
        Ok(())
    }
}
