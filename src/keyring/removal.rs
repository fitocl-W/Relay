//! 只删除确认页中选定的文件，按内容与文件身份防止误删被替换的密钥。
use super::*;
use ring::digest::{self, SHA256};

struct Snapshot {
    path: PathBuf,
    hash: digest::Digest,
}

fn regular(path: &Path) -> Result<fs::Metadata, String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "密钥不存在或不可读，请刷新列表。")?;
    if !meta.is_file() || linked(&meta) || meta.len() > 1 << 20 || !path.is_absolute() {
        return Err("仅允许删除普通密钥文件，已拒绝链接或无效路径。".into());
    }
    Ok(meta)
}

impl Snapshot {
    fn capture(path: &Path, fp: &str, public: bool, pass: Option<&str>) -> Result<Self, String> {
        regular(path)?;
        let raw = read_key(path)?;
        let hash = digest::digest(&SHA256, raw.as_bytes());
        let info = inspect(path)?;
        let actual = if info.fingerprint.is_empty() && !public {
            unlock(path, pass)?.public_key().fingerprint(HashAlg::Sha256).to_string()
        } else {
            info.fingerprint
        };
        if fp.is_empty()
            || actual != fp
            || public != info.public_only
            || digest::digest(&SHA256, read_key(path)?.as_bytes()).as_ref() != hash.as_ref()
        {
            return Err("文件已变化或指纹不一致，请刷新后重试。".into());
        }
        Ok(Self { path: path.to_owned(), hash })
    }

    fn checked(&self) -> Result<File, String> {
        regular(&self.path)?;
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::*;
            opts.access_mode(FILE_GENERIC_READ | DELETE)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut file = opts.open(&self.path).map_err(|_| "文件正被占用或没有删除权限。")?;
        let meta = file.metadata().map_err(|_| "无法核对文件属性。")?;
        if linked(&meta) || !meta.is_file() {
            return Err("文件类型已变化。".into());
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len().min(1 << 20) as usize));
        (&mut file).take((1 << 20) + 1).read_to_end(&mut bytes).map_err(|_| "无法核对密钥内容。")?;
        if digest::digest(&SHA256, &bytes).as_ref() != self.hash.as_ref() {
            return Err("确认期间文件已变化，取消删除。".into());
        }
        Ok(file)
    }

    fn delete(&self, file: File) -> Result<(), String> {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::*;
            let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
            // SAFETY: 使用刚刚核对过的打开句柄，避免按路径再次打开另一个文件。
            if unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle(),
                    FileDispositionInfo,
                    std::ptr::from_ref(&disposition).cast(),
                    std::mem::size_of_val(&disposition) as u32,
                )
            } == 0
            {
                return Err(format!("未能删除文件，{}", io::Error::last_os_error()));
            }
            Ok(())
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let before = file.metadata().map_err(|_| "密钥不可读。")?;
            let now = regular(&self.path)?;
            if before.dev() != now.dev() || before.ino() != now.ino() {
                return Err("密钥已被替换。".into());
            }
            fs::remove_file(&self.path).map_err(|e| format!("未能删除文件，{e}"))
        }
    }
}

pub struct LocalRemoval {
    primary: Snapshot,
    companion: Option<Snapshot>,
}

impl LocalRemoval {
    pub fn prepare(info: &KeyInfo, pass: Option<&str>) -> Result<Self, String> {
        let primary = Snapshot::capture(&info.path, &info.fingerprint, info.public_only, pass)?;
        let companion = if info.public_only {
            None
        } else {
            Snapshot::capture(&info.path.with_added_extension("pub"), &info.fingerprint, true, None).ok()
        };
        Ok(Self { primary, companion })
    }

    pub fn has_companion(&self) -> bool {
        self.companion.is_some()
    }
    pub fn path(&self) -> &Path {
        &self.primary.path
    }

    /// 同名但不匹配的公钥永不删除。删除前先核对全部被选中的文件。
    pub fn confirm(self, include_public: bool) -> Result<Option<String>, String> {
        let primary = self.primary.checked()?;
        let companion = self.companion.filter(|_| include_public);
        let check = companion.as_ref().map(Snapshot::checked).transpose()?;
        self.primary.delete(primary)?;
        if let (Some(c), Some(file)) = (companion, check)
            && let Err(e) = c.delete(file)
        {
            return Ok(Some(format!("私钥已删除，配套公钥仍保留。{e}")));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deleting_local_key_only_touches_selected_paths() {
        let d = tempfile::tempdir().unwrap();
        let key = generate(d.path(), "relay_pair", None).unwrap();
        let backup = d.path().join("other");
        fs::copy(&key.path, &backup).unwrap();
        let public = key.path.with_added_extension("pub");
        let plan = LocalRemoval::prepare(&key, None).unwrap();
        assert!(plan.has_companion());
        drop(plan);
        assert!(key.path.exists() && public.exists());
        LocalRemoval::prepare(&key, None).unwrap().confirm(false).unwrap();
        assert!(!key.path.exists() && public.exists() && backup.exists());
        let pub_info = inspect(&public).unwrap();
        LocalRemoval::prepare(&pub_info, None).unwrap().confirm(true).unwrap();
        assert!(!public.exists() && backup.exists());
        let key = generate(d.path(), "second", Some("test")).unwrap();
        LocalRemoval::prepare(&key, None).unwrap().confirm(true).unwrap();
        assert!(!key.path.exists() && !key.path.with_added_extension("pub").exists());
    }

    #[test]
    fn changed_or_unrelated_companion_is_protected() {
        let d = tempfile::tempdir().unwrap();
        let first = generate(d.path(), "one", None).unwrap();
        let second = generate(d.path(), "two", None).unwrap();
        let public = first.path.with_added_extension("pub");
        let plan = LocalRemoval::prepare(&first, None).unwrap();
        fs::copy(second.path.with_added_extension("pub"), &public).unwrap();
        assert!(plan.confirm(true).is_err());
        assert!(first.path.exists());
        let plan = LocalRemoval::prepare(&first, None).unwrap();
        assert!(!plan.has_companion());
        plan.confirm(true).unwrap();
        assert_eq!(inspect(&public).unwrap().fingerprint, second.fingerprint);
    }

    #[test]
    fn replacement_after_selection_aborts() {
        let d = tempfile::tempdir().unwrap();
        let a = generate(d.path(), "a", None).unwrap();
        let b = generate(d.path(), "b", None).unwrap();
        let plan = LocalRemoval::prepare(&a, None).unwrap();
        fs::copy(&b.path, &a.path).unwrap();
        assert!(plan.confirm(true).is_err());
        assert_eq!(inspect(&a.path).unwrap().fingerprint, b.fingerprint);
        assert!(LocalRemoval::prepare(&a, None).is_err());
        assert!(a.path.with_added_extension("pub").exists());
    }
}
