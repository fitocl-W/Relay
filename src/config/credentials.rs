//! 每次写密码都分配独立的凭据。新配置替换成功前绝不覆盖或移除原凭据。

use std::io;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub(super) struct Vault {
    isolated: bool,
}

pub(super) fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

impl Vault {
    pub(super) fn new(custom_dir: bool) -> Self {
        Self { isolated: custom_dir || std::env::var_os("RELAY_SSH_DIR").is_some() }
    }

    fn target(&self, id: &str) -> io::Result<String> {
        if !valid_id(id) {
            return Err(io::Error::other("密码凭据标识无效"));
        }
        // 测试构建的后端只在内存中保存。实际运行在自定义目录时不读取系统密码，
        // 也绝不将无法跨进程恢复的临时标识写回配置，避免丢失原有密码。
        if self.isolated && !cfg!(test) {
            return Err(io::Error::other("自定义 SSH 目录已隔离系统凭据，无法保存或读取系统密码"));
        }
        Ok(format!("Relay/SSH/{id}"))
    }

    pub(super) fn read(&self, id: &str) -> io::Result<String> {
        backend::read(&self.target(id)?)
    }

    pub(super) fn remove(&self, id: &str) -> io::Result<()> {
        backend::remove(&self.target(id)?)
    }

    pub(super) fn transaction(self) -> Transaction {
        Transaction { vault: self, created: Vec::new() }
    }
}

pub(super) struct Transaction {
    vault: Vault,
    created: Vec<String>,
}

impl Transaction {
    pub(super) fn add(&mut self, password: &str) -> io::Result<String> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(|_| io::Error::other("无法生成凭据标识"))?;
        let id = format!("{:032x}", u128::from_ne_bytes(bytes));
        backend::write(&self.vault.target(&id)?, password)?;
        self.created.push(id.clone());
        // 读回校验通过后才能用引用替换旧密码。
        if Zeroizing::new(self.vault.read(&id)?).as_str() != password {
            return Err(io::Error::other("系统凭据写入校验失败"));
        }
        Ok(id)
    }

    pub(super) fn commit(mut self) {
        self.created.clear();
    }
}

impl Drop for Transaction {
    fn drop(&mut self) {
        for id in &self.created {
            let _ = self.vault.remove(id);
        }
    }
}

#[cfg(all(windows, not(test)))]
mod backend {
    use super::*;
    use std::ptr;
    use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
    use windows_sys::Win32::Security::Credentials::{
        CRED_MAX_CREDENTIAL_BLOB_SIZE, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW,
        CredFree, CredReadW, CredWriteW,
    };

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain([0]).collect()
    }

    pub(super) fn write(target: &str, password: &str) -> io::Result<()> {
        let mut target = wide(target);
        let mut user = wide("Relay");
        let mut blob = Zeroizing::new(password.encode_utf16().collect::<Vec<_>>());
        if blob.len() > CRED_MAX_CREDENTIAL_BLOB_SIZE as usize / 2 {
            return Err(io::Error::other("密码超出 Windows 凭据管理器的长度限制"));
        }
        let credential = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: target.as_mut_ptr(),
            UserName: user.as_mut_ptr(),
            CredentialBlobSize: (blob.len() * 2) as u32,
            CredentialBlob: blob.as_mut_ptr().cast(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            ..Default::default()
        };
        // 所有指针在同步调用结束前保持有效，密码长度按字节计，不含终止符。
        if unsafe { CredWriteW(&credential, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn read(target: &str) -> io::Result<String> {
        let mut credential = ptr::null_mut();
        if unsafe { CredReadW(wide(target).as_ptr(), CRED_TYPE_GENERIC, 0, &mut credential) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // CredReadW 成功后凭据和二进制数据同属单个缓冲区，必须且仅需 CredFree 一次。
        unsafe {
            let data = (*credential).CredentialBlob;
            let len = (*credential).CredentialBlobSize as usize;
            let invalid = || io::Error::other("Windows 凭据中的密码格式无效");
            let result = if data.is_null() || len == 0 || !len.is_multiple_of(2) {
                Err(invalid())
            } else {
                let bytes = std::slice::from_raw_parts(data, len);
                let units =
                    Zeroizing::new(bytes.as_chunks::<2>().0.iter().map(|u| u16::from_le_bytes(*u)).collect::<Vec<_>>());
                String::from_utf16(&units).map_err(|_| invalid())
            };
            CredFree(credential.cast());
            result
        }
    }

    pub(super) fn remove(target: &str) -> io::Result<()> {
        if unsafe { CredDeleteW(wide(target).as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_NOT_FOUND as i32) {
                return Err(err);
            }
        }
        Ok(())
    }
}

#[cfg(all(target_os = "macos", not(test)))]
mod backend {
    use super::*;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    type Item = *mut c_void;
    const SERVICE: &[u8] = b"com.fitocl-w.relay.ssh";
    const NOT_FOUND: i32 = -25300;

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecKeychainAddGenericPassword(
            keychain: Item,
            service_len: u32,
            service: *const u8,
            account_len: u32,
            account: *const u8,
            password_len: u32,
            password: *const u8,
            item: *mut Item,
        ) -> i32;
        fn SecKeychainFindGenericPassword(
            keychains: *const c_void,
            service_len: u32,
            service: *const u8,
            account_len: u32,
            account: *const u8,
            password_len: *mut u32,
            password: *mut Item,
            item: *mut Item,
        ) -> i32;
        fn SecKeychainItemFreeContent(attributes: Item, data: Item) -> i32;
        fn SecKeychainItemDelete(item: Item) -> i32;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(item: *const c_void);
    }

    fn check(code: i32) -> io::Result<()> {
        if code == 0 { Ok(()) } else { Err(io::Error::other(format!("钥匙串访问失败（{code}）"))) }
    }

    pub(super) fn write(target: &str, password: &str) -> io::Result<()> {
        let len = u32::try_from(password.len()).map_err(|_| io::Error::other("密码过长"))?;
        // 直接调用系统 API，密码不经过命令行、环境变量或子进程。
        check(unsafe {
            SecKeychainAddGenericPassword(
                null_mut(),
                SERVICE.len() as u32,
                SERVICE.as_ptr(),
                target.len() as u32,
                target.as_ptr(),
                len,
                password.as_ptr(),
                null_mut(),
            )
        })
    }

    pub(super) fn read(target: &str) -> io::Result<String> {
        let (mut len, mut data) = (0, null_mut());
        unsafe {
            check(SecKeychainFindGenericPassword(
                null(),
                SERVICE.len() as u32,
                SERVICE.as_ptr(),
                target.len() as u32,
                target.as_ptr(),
                &mut len,
                &mut data,
                null_mut(),
            ))?;
            if data.is_null() {
                return Err(io::Error::other("钥匙串密码为空"));
            }
            let bytes = std::slice::from_raw_parts(data.cast::<u8>(), len as usize);
            let result =
                std::str::from_utf8(bytes).map(str::to_owned).map_err(|_| io::Error::other("钥匙串密码格式无效"));
            SecKeychainItemFreeContent(null_mut(), data);
            result
        }
    }

    pub(super) fn remove(target: &str) -> io::Result<()> {
        let mut item = null_mut();
        unsafe {
            let status = SecKeychainFindGenericPassword(
                null(),
                SERVICE.len() as u32,
                SERVICE.as_ptr(),
                target.len() as u32,
                target.as_ptr(),
                null_mut(),
                null_mut(),
                &mut item,
            );
            if status == NOT_FOUND {
                return Ok(());
            }
            check(status)?;
            let result = check(SecKeychainItemDelete(item));
            CFRelease(item);
            result
        }
    }
}

#[cfg(not(any(windows, target_os = "macos", test)))]
mod backend {
    use super::*;

    fn unsupported<T>() -> io::Result<T> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "当前平台未启用系统凭据存储"))
    }

    pub(super) fn write(_: &str, _: &str) -> io::Result<()> {
        unsupported()
    }
    pub(super) fn read(_: &str) -> io::Result<String> {
        unsupported()
    }
    pub(super) fn remove(_: &str) -> io::Result<()> {
        unsupported()
    }
}

#[cfg(test)]
pub(super) mod backend {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    thread_local! {
        static STORE: RefCell<HashMap<String, Zeroizing<String>>> = RefCell::new(HashMap::new());
        pub(in crate::config) static FAIL_AFTER: Cell<Option<usize>> = const { Cell::new(None) };
    }

    pub(in crate::config) fn count() -> usize {
        STORE.with_borrow(HashMap::len)
    }

    pub(super) fn write(target: &str, password: &str) -> io::Result<()> {
        if let Some(remaining) = FAIL_AFTER.get() {
            if remaining == 0 {
                return Err(io::Error::other("模拟凭据存储失败"));
            }
            FAIL_AFTER.set(Some(remaining - 1));
        }
        STORE.with_borrow_mut(|store| store.insert(target.into(), Zeroizing::new(password.into())));
        Ok(())
    }

    pub(super) fn read(target: &str) -> io::Result<String> {
        STORE
            .with_borrow(|store| store.get(target).map(|s| s.to_string()).ok_or_else(|| io::Error::other("未找到凭据")))
    }

    pub(super) fn remove(target: &str) -> io::Result<()> {
        STORE.with_borrow_mut(|store| store.remove(target));
        Ok(())
    }
}
