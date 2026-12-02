use zeroize::Zeroizing;

use crate::error::{CoreError, CoreResult};

#[cfg(target_os = "windows")]
mod win {
    use super::*;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    const ENTROPY: &[u8] = b"ssh-mcp-master-key:v1";

    pub fn protect_current_user(plaintext: &[u8]) -> CoreResult<Vec<u8>> {
        let mut in_buf = plaintext.to_vec();
        let mut entropy_buf = ENTROPY.to_vec();
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: in_buf.len() as u32,
            pbData: in_buf.as_mut_ptr(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy_buf.len() as u32,
            pbData: entropy_buf.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };

        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                null(),
                &entropy_blob,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        zeroize::Zeroize::zeroize(&mut in_buf);

        if ok == 0 || out_blob.pbData.is_null() {
            return Err(CoreError::Crypto(
                "Windows DPAPI 加密主密钥失败".to_string(),
            ));
        }

        let protected = unsafe {
            std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
        };
        unsafe {
            LocalFree(out_blob.pbData as _);
        }
        Ok(protected)
    }

    pub fn unprotect_current_user(ciphertext: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
        let mut in_buf = ciphertext.to_vec();
        let mut entropy_buf = ENTROPY.to_vec();
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: in_buf.len() as u32,
            pbData: in_buf.as_mut_ptr(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy_buf.len() as u32,
            pbData: entropy_buf.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };

        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                null_mut(),
                &entropy_blob,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };

        if ok == 0 || out_blob.pbData.is_null() {
            return Err(CoreError::Crypto(
                "Windows DPAPI 解密主密钥失败（可能当前登录用户与创建者不一致）".to_string(),
            ));
        }

        let slice =
            unsafe { std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize) };
        let plain = Zeroizing::new(slice.to_vec());
        zeroize::Zeroize::zeroize(slice);
        unsafe {
            LocalFree(out_blob.pbData as _);
        }
        Ok(plain)
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::sync::OnceLock;

    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    use parking_lot::Mutex;
    use rand::RngCore;
    use security_framework::passwords::{get_generic_password, set_generic_password};

    const KEYCHAIN_SERVICE: &str = "com.sshmcp.console";
    const KEYCHAIN_ACCOUNT: &str = "vault-kek-v1";
    const HEADER: &[u8] = b"SSHMCP_KC1";
    const AAD: &[u8] = b"ssh-mcp-master-key:v1";

    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

    static CACHED_KEK: OnceLock<Mutex<Option<Zeroizing<[u8; 32]>>>> = OnceLock::new();

    fn cache() -> &'static Mutex<Option<Zeroizing<[u8; 32]>>> {
        CACHED_KEK.get_or_init(|| Mutex::new(None))
    }

    fn allow_ephemeral_test_kek() -> bool {
        std::env::var("SSH_MCP_TEST_ALLOW_EPHEMERAL_KEK")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    }

    fn load_or_create_kek(allow_create: bool) -> CoreResult<Zeroizing<[u8; 32]>> {
        let mut guard = cache().lock();
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }

        // In headless CI tests (when explicitly opted in via env var), bypass macOS Login
        // Keychain so tests never block on GUI keychain unlock prompts.
        if allow_ephemeral_test_kek() {
            let mut kek = Zeroizing::new([0u8; 32]);
            rand::thread_rng().fill_bytes(&mut *kek);
            *guard = Some(kek.clone());
            return Ok(kek);
        }

        match get_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT) {
            Ok(raw) => {
                let raw = Zeroizing::new(raw);
                if raw.len() != 32 {
                    return Err(CoreError::Crypto(
                        "macOS 钥匙串中的主包装密钥长度异常".to_string(),
                    ));
                }
                let mut kek = Zeroizing::new([0u8; 32]);
                kek.copy_from_slice(&raw);
                *guard = Some(kek.clone());
                Ok(kek)
            }
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND && allow_create => {
                let mut kek = Zeroizing::new([0u8; 32]);
                rand::thread_rng().fill_bytes(&mut *kek);
                set_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, &*kek).map_err(
                    |set_err| {
                        CoreError::Crypto(format!(
                            "写入 macOS 钥匙串主密钥失败 (OSStatus {}): {set_err}",
                            set_err.code()
                        ))
                    },
                )?;
                *guard = Some(kek.clone());
                Ok(kek)
            }
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => Err(CoreError::Crypto(
                "macOS 钥匙串中未找到主密钥（可能钥匙串项已被手动删除）".to_string(),
            )),
            Err(err) => Err(CoreError::Crypto(format!(
                "无法访问 macOS 钥匙串 (OSStatus {})，请在系统授权提示中点击「始终允许」以解锁服务器凭据: {err}",
                err.code()
            ))),
        }
    }

    pub fn protect_current_user(plaintext: &[u8]) -> CoreResult<Vec<u8>> {
        let kek = load_or_create_kek(true)?;
        let cipher = Aes256Gcm::new_from_slice(&*kek)
            .map_err(|_| CoreError::Crypto("初始化 macOS 钥匙串加密器失败".to_string()))?;

        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: AAD,
                },
            )
            .map_err(|_| CoreError::Crypto("使用 macOS 钥匙串加密主密钥失败".to_string()))?;

        let mut out = Vec::with_capacity(HEADER.len() + nonce_bytes.len() + ct.len());
        out.extend_from_slice(HEADER);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn unprotect_current_user(ciphertext: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
        if ciphertext.len() < HEADER.len() + 12 + 16 || !ciphertext.starts_with(HEADER) {
            return Err(CoreError::Crypto(
                "macOS 主密钥文件格式无效或已损坏".to_string(),
            ));
        }

        let kek = load_or_create_kek(false)?;
        let cipher = Aes256Gcm::new_from_slice(&*kek)
            .map_err(|_| CoreError::Crypto("初始化 macOS 钥匙串解密器失败".to_string()))?;

        let nonce = Nonce::from_slice(&ciphertext[HEADER.len()..HEADER.len() + 12]);
        let body = &ciphertext[HEADER.len() + 12..];

        let plain = cipher
            .decrypt(nonce, Payload { msg: body, aad: AAD })
            .map_err(|_| {
                CoreError::Crypto(
                    "macOS 钥匙串解密主密钥失败（可能钥匙串密钥与当前数据目录不匹配）".to_string(),
                )
            })?;
        Ok(Zeroizing::new(plain))
    }
}

/// Protects local master key bytes for the current OS user:
/// - Windows: Win32 DPAPI (`CryptProtectData`)
/// - macOS: Login Keychain KEK + AES-256-GCM
pub fn dpapi_protect(plaintext: &[u8]) -> CoreResult<Vec<u8>> {
    #[cfg(target_os = "windows")]
    {
        win::protect_current_user(plaintext)
    }
    #[cfg(target_os = "macos")]
    {
        macos::protect_current_user(plaintext)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = plaintext;
        Err(CoreError::Internal(
            "当前操作系统暂不支持系统级主密钥保护".to_string(),
        ))
    }
}

/// Unprotects local master key bytes previously protected by `dpapi_protect`.
pub fn dpapi_unprotect(ciphertext: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
    #[cfg(target_os = "windows")]
    {
        win::unprotect_current_user(ciphertext)
    }
    #[cfg(target_os = "macos")]
    {
        macos::unprotect_current_user(ciphertext)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = ciphertext;
        Err(CoreError::Internal(
            "当前操作系统暂不支持系统级主密钥保护".to_string(),
        ))
    }
}
