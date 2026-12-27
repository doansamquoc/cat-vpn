use std::fs;
use std::io::{self, Write};
use std::path::Path;
use uuid::Uuid;

/// Creates `path` (and missing parent directories) with `0o700` permissions on Unix,
/// rejecting symlinks and directories not owned by the effective user.
pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("Refusing to use symlinked directory: {}", path.display()),
                ));
            }
            if !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("Path exists and is not a directory: {}", path.display()),
                ));
            }
            let euid = unsafe { libc::geteuid() };
            if meta.uid() != euid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "Directory {} is owned by uid {}, expected {euid}",
                        path.display(),
                        meta.uid()
                    ),
                ));
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            return Ok(());
        }

        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path)?;

        let meta = fs::symlink_metadata(path)?;
        let euid = unsafe { libc::geteuid() };
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("Private directory verification failed: {}", path.display()),
            ));
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

/// Atomically writes `content` to `path` with `0o600` permissions from creation (no TOCTOU window),
/// refusing to write through an existing symlink.
pub fn write_private_file(path: &Path, content: &str) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Path has no parent directory: {}", path.display()),
        )
    })?;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("Refusing to overwrite symlink: {}", path.display()),
            ));
        }
    }

    let tmp_name = format!(".cat-vpn-tmp-{}", Uuid::new_v4());
    let tmp_path = parent.join(tmp_name);

    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    let write_res = (|| -> io::Result<()> {
        let mut file = open_opts.open(&tmp_path)?;
        file.write_all(content.as_bytes())?;
        file.flush()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("cat_vpn_fs_util_{label}_{nanos}"))
    }

    #[test]
    fn writes_private_file_atomically_with_0600_and_leaves_no_temp_files() {
        let dir = unique_dir("atomic");
        ensure_private_dir(&dir).unwrap();
        let target = dir.join("secret.conf");
        write_private_file(&target, "first").unwrap();
        write_private_file(&target, "second").unwrap();

        assert_eq!(fs::read_to_string(&target).unwrap(), "second");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries, vec!["secret.conf".to_string()]);

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_directory_and_symlink_target_file() {
        use std::os::unix::fs::symlink;

        let dir = unique_dir("symlink");
        ensure_private_dir(&dir).unwrap();

        let real_dir = dir.join("real");
        ensure_private_dir(&real_dir).unwrap();
        let link_dir = dir.join("link_dir");
        symlink(&real_dir, &link_dir).unwrap();
        assert!(ensure_private_dir(&link_dir).is_err());

        let real_file = dir.join("real_file");
        write_private_file(&real_file, "ok").unwrap();
        let link_file = dir.join("link_file");
        symlink(&real_file, &link_file).unwrap();
        assert!(write_private_file(&link_file, "overwrite").is_err());
        assert_eq!(fs::read_to_string(&real_file).unwrap(), "ok");

        let _ = fs::remove_dir_all(dir);
    }
}
