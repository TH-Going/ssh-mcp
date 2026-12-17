use std::borrow::Cow;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use chrono::Utc;
use parking_lot::Mutex;
use russh::keys::agent::client::AgentClient;
use russh::keys::{decode_secret_key, load_secret_key, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{client, ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Disconnect, Sig};
use russh_sftp::client::{Config as SftpConfig, SftpSession};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::db::AppDatabase;
use crate::docker::{
    build_delete_command, build_docker_command, is_docker_operation, parse_docker_result,
    quote_posix,
};
use crate::error::{CoreError, CoreResult};
use crate::events::CoreEventSink;
use crate::models::{
    ConnectionStatus, DirectProbeResult, DockerCleanupTarget, Server, ServerMetrics,
    SshAuthentication, ToolOperation,
};
use crate::security::{hex_encode, redact_json_value, redact_text, sha256_file_prefixed};

const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const SFTP_REQUEST_TIMEOUT_SECS: u64 = 120;
const SFTP_MAX_CONCURRENT_WRITES: usize = 32;
const SFTP_MAX_CONCURRENT_READS: usize = 32;
const SFTP_WRITE_PACKET_LEN: u32 = 32 * 1024;
const SFTP_IO_BUFFER_BYTES: usize = 256 * 1024;
/// Files strictly larger than this threshold use transparent chunked resumable upload.
const CHUNKED_UPLOAD_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;
const CHUNKED_UPLOAD_PART_BYTES: u64 = 16 * 1024 * 1024;
const CHUNKED_UPLOAD_MAX_RETRIES: usize = 4;
const METRICS_SCRIPT: &str = r#"read _ u1 n1 s1 i1 w1 q1 sq1 st1 _ < /proc/stat
sleep 0.15
read _ u2 n2 s2 i2 w2 q2 sq2 st2 _ < /proc/stat
printf 'CPU1=%s %s %s %s %s %s %s %s\n' "$u1" "$n1" "$s1" "$i1" "$w1" "$q1" "$sq1" "$st1"
printf 'CPU2=%s %s %s %s %s %s %s %s\n' "$u2" "$n2" "$s2" "$i2" "$w2" "$q2" "$sq2" "$st2"
awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} /^MemFree:/{f=$2} /^Buffers:/{b=$2} /^Cached:/{c=$2} END{if(a>0) printf "MEM=%d %d\n", t-a, t; else printf "MEM=%d %d\n", t-f-b-c, t}' /proc/meminfo
df -P -k / | tail -n 1 | awk '{printf "DISK=%s %s\n", $3, $2}'"#;

#[derive(Debug, Clone)]
pub struct ExecutionResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub structured_result: Option<serde_json::Value>,
    pub output_truncated: bool,
    pub executed_command: Option<String>,
}

pub struct SshClientHandler {
    trusted_fingerprint: Option<String>,
    observed_fingerprint: Arc<Mutex<Option<String>>>,
}

impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fp = compute_sha256_fingerprint(server_public_key);
        *self.observed_fingerprint.lock() = Some(fp.clone());
        Ok(self.trusted_fingerprint.as_deref() == Some(fp.as_str()))
    }
}

pub struct PtySessionParts {
    pub read_half: ChannelReadHalf,
    pub write_half: ChannelWriteHalf<client::Msg>,
    pub handle: client::Handle<SshClientHandler>,
}

struct ConnectedSession {
    handle: client::Handle<SshClientHandler>,
    secrets: Vec<String>,
    sudo_password: Option<String>,
    latency_ms: u32,
}

pub struct SshService {
    db: Arc<AppDatabase>,
    events: Arc<dyn CoreEventSink>,
}

impl SshService {
    pub fn new(db: Arc<AppDatabase>, events: Arc<dyn CoreEventSink>) -> Arc<Self> {
        Arc::new(Self { db, events })
    }

    /// Directly probes a server's SSH connection (and optionally collects CPU/Memory/Disk metrics)
    /// without creating a row in `jobs`.
    pub async fn probe_server(
        &self,
        server: &Server,
        collect_metrics: bool,
    ) -> CoreResult<DirectProbeResult> {
        self.probe_server_with_cancel(server, collect_metrics, CancellationToken::new())
            .await
    }

    pub async fn probe_server_with_cancel(
        &self,
        server: &Server,
        collect_metrics: bool,
        cancel: CancellationToken,
    ) -> CoreResult<DirectProbeResult> {
        let conn = self.connect(server, &cancel).await?;
        let latency_ms = conn.latency_ms;

        let mut metrics = None;
        if collect_metrics {
            if cancel.is_cancelled() {
                let _ = conn
                    .handle
                    .disconnect(Disconnect::ByApplication, "", "en")
                    .await;
                return Err(CoreError::Cancelled);
            }
            if let Ok(raw) = self
                .exec_raw(&conn.handle, METRICS_SCRIPT, false, None, 15, &cancel)
                .await
            {
                if raw.exit_code == Some(0) {
                    metrics = parse_metrics_output(&raw.stdout);
                }
            }
        }

        let _ = conn
            .handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;

        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }

        let (updated, _) = self.db.update_connection_probe(
            &server.id,
            ConnectionStatus::Online,
            Some(latency_ms),
            None,
            metrics.as_ref(),
        )?;
        self.events.on_state_changed();

        Ok(DirectProbeResult {
            server: updated,
            latency_ms: Some(latency_ms),
        })
    }

    pub async fn execute_operation(
        &self,
        server: &Server,
        operation: &ToolOperation,
        default_timeout_secs: u32,
        cancel: CancellationToken,
    ) -> CoreResult<ExecutionResult> {
        if let ToolOperation::FileUpload {
            local_path,
            remote_path,
            overwrite,
            content_digest,
            ..
        } = operation
        {
            return self
                .execute_file_upload(
                    server,
                    local_path,
                    remote_path,
                    *overwrite,
                    content_digest.as_deref(),
                    &cancel,
                )
                .await;
        }

        let mut conn = self.connect(server, &cancel).await?;
        let latency_ms = conn.latency_ms;

        let result = match operation {
            ToolOperation::ServerCheck => {
                let mut metrics = None;
                if let Ok(raw) = self
                    .exec_raw(&conn.handle, METRICS_SCRIPT, false, None, 15, &cancel)
                    .await
                {
                    if raw.exit_code == Some(0) {
                        metrics = parse_metrics_output(&raw.stdout);
                    }
                }
                let _ = self.db.update_connection_probe(
                    &server.id,
                    ConnectionStatus::Online,
                    Some(latency_ms),
                    None,
                    metrics.as_ref(),
                );
                Ok(ExecutionResult {
                    exit_code: Some(0),
                    stdout: format!("SSH 连接成功 · {latency_ms}ms\n"),
                    stderr: String::new(),
                    structured_result: None,
                    output_truncated: false,
                    executed_command: None,
                })
            }
            ToolOperation::FileUpload { .. } => unreachable!("handled by execute_file_upload"),
            ToolOperation::FileDownload {
                remote_path,
                local_path,
                overwrite,
                ..
            } => {
                let logical = format!("sftp download {remote_path} -> {local_path}");
                self.sftp_download(&conn.handle, remote_path, local_path, *overwrite, &cancel)
                    .await?;
                let _ = self.db.update_connection_probe(
                    &server.id,
                    ConnectionStatus::Online,
                    Some(latency_ms),
                    None,
                    None,
                );
                Ok(ExecutionResult {
                    exit_code: Some(0),
                    stdout: format!("已下载到 {local_path}\n"),
                    stderr: String::new(),
                    structured_result: None,
                    output_truncated: false,
                    executed_command: Some(redact_text(&logical, &conn.secrets)),
                })
            }
            other => {
                let cmd = build_remote_command(other)?;
                let timeout = other
                    .timeout_seconds()
                    .unwrap_or(default_timeout_secs)
                    .clamp(1, 1800);
                let raw = self
                    .exec_raw(
                        &conn.handle,
                        &cmd,
                        other.uses_sudo(),
                        conn.sudo_password.as_deref(),
                        timeout,
                        &cancel,
                    )
                    .await?;
                let _ = self.db.update_connection_probe(
                    &server.id,
                    ConnectionStatus::Online,
                    Some(latency_ms),
                    None,
                    None,
                );

                let stdout = redact_text(&raw.stdout, &conn.secrets);
                let stderr = redact_text(&raw.stderr, &conn.secrets);
                let structured = if raw.exit_code == Some(0) && is_docker_operation(other) {
                    parse_docker_result(other, &stdout)
                        .ok()
                        .map(|v| redact_json_value(&v, &conn.secrets))
                } else {
                    None
                };

                Ok(ExecutionResult {
                    exit_code: raw.exit_code,
                    stdout,
                    stderr,
                    structured_result: structured,
                    output_truncated: false,
                    executed_command: Some(redact_text(&cmd, &conn.secrets)),
                })
            }
        };

        let _ = conn
            .handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
        for s in &mut conn.secrets {
            zeroize::Zeroize::zeroize(s);
        }
        result
    }

    pub async fn execute_cleanup_delete(
        &self,
        server: &Server,
        target: &DockerCleanupTarget,
        sudo: bool,
        timeout_secs: u32,
        cancel: CancellationToken,
    ) -> CoreResult<ExecutionResult> {
        let cmd = build_delete_command(target)?;
        let mut conn = self.connect(server, &cancel).await?;
        let raw_res = self
            .exec_raw(
                &conn.handle,
                &cmd,
                sudo,
                conn.sudo_password.as_deref(),
                timeout_secs.clamp(1, 1800),
                &cancel,
            )
            .await;
        let _ = conn
            .handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;

        let raw = raw_res?;
        let stdout = redact_text(&raw.stdout, &conn.secrets);
        let stderr = redact_text(&raw.stderr, &conn.secrets);
        let exec_cmd = redact_text(&cmd, &conn.secrets);
        for s in &mut conn.secrets {
            zeroize::Zeroize::zeroize(s);
        }

        Ok(ExecutionResult {
            exit_code: raw.exit_code,
            stdout,
            stderr,
            structured_result: None,
            output_truncated: false,
            executed_command: Some(exec_cmd),
        })
    }

    pub async fn open_pty(
        &self,
        server: &Server,
        cols: u32,
        rows: u32,
    ) -> CoreResult<PtySessionParts> {
        let cancel = CancellationToken::new();
        let mut conn = self.connect(server, &cancel).await?;
        for s in &mut conn.secrets {
            zeroize::Zeroize::zeroize(s);
        }

        let channel = tokio::time::timeout(
            Duration::from_secs(15),
            conn.handle.channel_open_session(),
        )
        .await
        .map_err(|_| CoreError::Timeout)?
        .map_err(|e| CoreError::Ssh(format!("无法打开 SSH 终端通道: {e}")))?;

        channel
            .request_pty(true, "xterm-256color", cols.max(20), rows.max(5), 0, 0, &[])
            .await
            .map_err(|e| CoreError::Ssh(format!("请求远程 PTY 失败: {e}")))?;

        channel
            .request_shell(true)
            .await
            .map_err(|e| CoreError::Ssh(format!("启动远程交互式 Shell 失败: {e}")))?;

        let (read_half, write_half) = channel.split();
        Ok(PtySessionParts {
            read_half,
            write_half,
            handle: conn.handle,
        })
    }

    async fn connect(
        &self,
        server: &Server,
        cancel: &CancellationToken,
    ) -> CoreResult<ConnectedSession> {
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }

        let secret = self.db.get_secret(&server.id)?;
        let trusted_fp = self.db.get_trusted_host_key(&server.id)?;
        let observed_fp = Arc::new(Mutex::new(None));

        let mut secrets = Vec::new();
        if let SshAuthentication::Password { password } = &secret.authentication {
            secrets.push(password.clone());
        } else if let SshAuthentication::ManagedKey {
            passphrase: Some(p),
            ..
        }
        | SshAuthentication::LocalKeyPath {
            passphrase: Some(p),
            ..
        } = &secret.authentication
        {
            if !p.is_empty() {
                secrets.push(p.clone());
            }
        }
        if let Some(sudo_pw) = &secret.sudo_password {
            if !sudo_pw.is_empty() {
                secrets.push(sudo_pw.clone());
            }
        }

        let cfg = Arc::new(build_client_config());

        let handler = SshClientHandler {
            trusted_fingerprint: trusted_fp.clone(),
            observed_fingerprint: Arc::clone(&observed_fp),
        };

        let start = Instant::now();
        let addr = (server.host.as_str(), server.port);
        let connect_fut = client::connect(cfg, addr, handler);

        let handle_res = tokio::select! {
            _ = cancel.cancelled() => return Err(CoreError::Cancelled),
            res = tokio::time::timeout(Duration::from_secs(15), connect_fut) => {
                match res {
                    Ok(inner) => inner,
                    Err(_) => {
                        self.record_offline_and_maybe_alert(server, "SSH 连接超时，请检查网络或端口");
                        return Err(CoreError::Ssh("SSH 连接超时，请检查网络或端口".to_string()));
                    }
                }
            }
        };

        let mut handle = match handle_res {
            Ok(h) => h,
            Err(err) => {
                let maybe_obs = observed_fp.lock().clone();
                if let Some(obs) = maybe_obs {
                    if trusted_fp.as_deref() != Some(obs.as_str()) {
                        let (_, is_changed) =
                            self.db.record_host_key_observation(&server.id, &obs)?;
                        self.events.on_state_changed();
                        return if is_changed {
                            Err(CoreError::HostKeyChanged { fingerprint: obs })
                        } else {
                            Err(CoreError::HostKeyRequired { fingerprint: obs })
                        };
                    }
                }
                let redacted = redact_text(&format!("SSH 握手失败: {err}"), &secrets);
                self.record_offline_and_maybe_alert(server, &redacted);
                return Err(CoreError::Ssh(redacted));
            }
        };

        let auth_ok = match &secret.authentication {
            SshAuthentication::Password { password } => handle
                .authenticate_password(&server.username, password)
                .await
                .map(|r| r.success())
                .map_err(|e| format!("密码认证错误: {e}")),
            SshAuthentication::ManagedKey {
                private_key,
                passphrase,
            } => {
                let key = decode_secret_key(
                    private_key,
                    passphrase.as_deref().filter(|s| !s.is_empty()),
                )
                .map_err(|e| CoreError::Ssh(format!("解析托管私钥失败: {e}")))?;
                let rsa_hash = handle
                    .best_supported_rsa_hash()
                    .await
                    .ok()
                    .flatten()
                    .flatten();
                let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash);
                handle
                    .authenticate_publickey(&server.username, key_with_alg)
                    .await
                    .map(|r| r.success())
                    .map_err(|e| format!("公钥认证错误: {e}"))
            }
            SshAuthentication::LocalKeyPath { path, passphrase } => {
                let trimmed = path.trim();
                if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("ssh-agent") {
                    authenticate_via_system_agent(&mut handle, &server.username).await
                } else {
                    let resolved = crate::platform::expand_tilde_path(trimmed);
                    let key = load_secret_key(
                        &resolved,
                        passphrase.as_deref().filter(|s| !s.is_empty()),
                    )
                    .map_err(|e| {
                        CoreError::Ssh(format!(
                            "读取本机密钥 ({}) 失败: {e}",
                            resolved.display()
                        ))
                    })?;
                    let rsa_hash = handle
                        .best_supported_rsa_hash()
                        .await
                        .ok()
                        .flatten()
                        .flatten();
                    let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash);
                    handle
                        .authenticate_publickey(&server.username, key_with_alg)
                        .await
                        .map(|r| r.success())
                        .map_err(|e| format!("本机密钥认证错误: {e}"))
                }
            }
        };

        match auth_ok {
            Ok(true) => {
                let latency_ms = start.elapsed().as_millis().min(u32::MAX as u128) as u32;
                Ok(ConnectedSession {
                    handle,
                    secrets,
                    sudo_password: secret.sudo_password.clone(),
                    latency_ms,
                })
            }
            Ok(false) => {
                let msg = "SSH 身份认证被服务器拒绝，请检查用户名或密钥/密码";
                self.record_offline_and_maybe_alert(server, msg);
                Err(CoreError::Ssh(msg.to_string()))
            }
            Err(e) => {
                let redacted = redact_text(&e, &secrets);
                self.record_offline_and_maybe_alert(server, &redacted);
                Err(CoreError::Ssh(redacted))
            }
        }
    }

    fn record_offline_and_maybe_alert(&self, server: &Server, err_msg: &str) {
        if let Ok((updated, transitioned_offline)) = self.db.update_connection_probe(
            &server.id,
            ConnectionStatus::Offline,
            None,
            Some(err_msg),
            None,
        ) {
            self.events.on_state_changed();
            if transitioned_offline {
                let alerts_on = self
                    .db
                    .get_raw_settings()
                    .map(|s| s.failure_alerts_enabled)
                    .unwrap_or(true);
                if alerts_on {
                    self.events.on_failure_alert(
                        &format!("服务器离线告警 · {}", updated.name),
                        &format!("{}:{} 连接中断：{}", updated.host, updated.port, err_msg),
                        Some(&updated.id),
                        None,
                    );
                }
            }
        }
    }

    async fn exec_raw(
        &self,
        handle: &client::Handle<SshClientHandler>,
        command: &str,
        sudo: bool,
        sudo_password: Option<&str>,
        timeout_secs: u32,
        cancel: &CancellationToken,
    ) -> CoreResult<RawExecOutput> {
        let remote_cmd = if sudo {
            if sudo_password.is_some_and(|s| !s.is_empty()) {
                format!("sudo -S -p '' -- sh -c {}", quote_posix(command))
            } else {
                format!("sudo -n -- sh -c {}", quote_posix(command))
            }
        } else {
            command.to_string()
        };

        let mut channel = handle
            .channel_open_session()
            .await
            .map_err(|e| CoreError::Ssh(format!("打开执行通道失败: {e}")))?;

        channel
            .exec(true, remote_cmd.into_bytes())
            .await
            .map_err(|e| CoreError::Ssh(format!("发送远程命令失败: {e}")))?;

        if sudo {
            if let Some(pw) = sudo_password.filter(|s| !s.is_empty()) {
                let mut line = pw.as_bytes().to_vec();
                line.push(b'\n');
                let _ = channel.data(&line[..]).await;
                zeroize::Zeroize::zeroize(&mut line);
            }
        }
        let _ = channel.eof().await;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code: Option<i32> = None;
        let deadline = tokio::time::sleep(Duration::from_secs(timeout_secs as u64));
        tokio::pin!(deadline);

        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = channel.signal(Sig::TERM).await;
                    let _ = channel.close().await;
                    return Err(CoreError::Cancelled);
                }
                _ = &mut deadline => {
                    let _ = channel.signal(Sig::TERM).await;
                    let _ = channel.close().await;
                    return Err(CoreError::Timeout);
                }
                msg = channel.wait() => {
                    match msg {
                        Some(ChannelMsg::Data { data }) => {
                            if stdout.len() + stderr.len() + data.len() > MAX_OUTPUT_BYTES {
                                let _ = channel.signal(Sig::TERM).await;
                                return Err(CoreError::Ssh("远程输出超过 16 MiB 安全上限".to_string()));
                            }
                            stdout.extend_from_slice(&data);
                        }
                        Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                            if stdout.len() + stderr.len() + data.len() > MAX_OUTPUT_BYTES {
                                let _ = channel.signal(Sig::TERM).await;
                                return Err(CoreError::Ssh("远程输出超过 16 MiB 安全上限".to_string()));
                            }
                            stderr.extend_from_slice(&data);
                        }
                        Some(ChannelMsg::ExitStatus { exit_status }) => {
                            exit_code = Some(exit_status as i32);
                        }
                        Some(ChannelMsg::Close) | None => break,
                        _ => {}
                    }
                }
            }
        }

        Ok(RawExecOutput {
            exit_code,
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }

    async fn open_sftp_session(
        &self,
        handle: &client::Handle<SshClientHandler>,
    ) -> CoreResult<SftpSession> {
        let channel = handle
            .channel_open_session()
            .await
            .map_err(|e| CoreError::Ssh(format!("打开 SFTP 通道失败: {e}")))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| CoreError::Ssh(format!("启动 SFTP 子系统失败: {e}")))?;

        let sftp = SftpSession::new_with_config(channel.into_stream(), build_sftp_config())
            .await
            .map_err(|e| CoreError::Ssh(format!("SFTP 握手失败: {e}")))?;
        Ok(sftp)
    }

    async fn execute_file_upload(
        &self,
        server: &Server,
        local_path: &str,
        remote_path: &str,
        overwrite: bool,
        content_digest: Option<&str>,
        cancel: &CancellationToken,
    ) -> CoreResult<ExecutionResult> {
        let meta = tokio::fs::metadata(local_path).await.map_err(|e| {
            CoreError::InvalidInput(format!("无法读取待上传本机文件 ({local_path}): {e}"))
        })?;
        let total_size = meta.len();
        let logical = format!("sftp upload {local_path} -> {remote_path}");

        if should_use_chunked_upload(total_size) {
            let digest_prefixed = match content_digest.filter(|s| !s.trim().is_empty()) {
                Some(d) => d.to_string(),
                None => {
                    let p = local_path.to_string();
                    tokio::task::spawn_blocking(move || sha256_file_prefixed(Path::new(&p)))
                        .await
                        .map_err(|e| CoreError::Internal(format!("计算文件摘要失败: {e}")))??
                }
            };
            let (summary, latency_ms, secrets) = self
                .sftp_upload_chunked(
                    server,
                    local_path,
                    remote_path,
                    overwrite,
                    total_size,
                    &digest_prefixed,
                    cancel,
                )
                .await?;
            let _ = self.db.update_connection_probe(
                &server.id,
                ConnectionStatus::Online,
                Some(latency_ms),
                None,
                None,
            );
            let mut secrets = secrets;
            let exec_cmd = redact_text(&logical, &secrets);
            for s in &mut secrets {
                zeroize::Zeroize::zeroize(s);
            }
            return Ok(ExecutionResult {
                exit_code: Some(0),
                stdout: format!(
                    "已通过分片续传上传到 {remote_path}（{total_size} 字节，共 {} 片，复用 {} 片，重试 {} 次，SHA-256 校验通过）\n",
                    summary.total_parts, summary.reused_parts, summary.retried_attempts
                ),
                stderr: String::new(),
                structured_result: Some(serde_json::json!({
                    "mode": "chunked",
                    "remotePath": remote_path,
                    "totalBytes": total_size,
                    "chunkBytes": CHUNKED_UPLOAD_PART_BYTES,
                    "totalParts": summary.total_parts,
                    "reusedParts": summary.reused_parts,
                    "uploadedParts": summary.uploaded_parts,
                    "retriedAttempts": summary.retried_attempts,
                    "sha256": summary.expected_sha256,
                })),
                output_truncated: false,
                executed_command: Some(exec_cmd),
            });
        }

        let mut last_err: Option<CoreError> = None;
        for attempt in 0..=1 {
            if cancel.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            let mut conn = match self.connect(server, cancel).await {
                Ok(c) => c,
                Err(e) => {
                    if attempt == 0 && !matches!(e, CoreError::Cancelled | CoreError::HostKeyRequired { .. } | CoreError::HostKeyChanged { .. }) {
                        last_err = Some(e);
                        sleep_with_cancel(Duration::from_secs(2), cancel).await?;
                        continue;
                    }
                    return Err(e);
                }
            };
            let latency_ms = conn.latency_ms;
            let upload_res = self
                .sftp_upload(&conn.handle, local_path, remote_path, overwrite, cancel)
                .await;
            let _ = conn
                .handle
                .disconnect(Disconnect::ByApplication, "", "en")
                .await;
            let exec_cmd = redact_text(&logical, &conn.secrets);
            for s in &mut conn.secrets {
                zeroize::Zeroize::zeroize(s);
            }
            match upload_res {
                Ok(()) => {
                    let _ = self.db.update_connection_probe(
                        &server.id,
                        ConnectionStatus::Online,
                        Some(latency_ms),
                        None,
                        None,
                    );
                    return Ok(ExecutionResult {
                        exit_code: Some(0),
                        stdout: format!("已上传到 {remote_path}（{total_size} 字节）\n"),
                        stderr: String::new(),
                        structured_result: None,
                        output_truncated: false,
                        executed_command: Some(exec_cmd),
                    });
                }
                Err(e) if attempt == 0 && is_retryable_transfer_error(&e) => {
                    last_err = Some(e);
                    sleep_with_cancel(Duration::from_secs(2), cancel).await?;
                }
                Err(e) => return Err(e),
            }
        }

        Err(last_err.unwrap_or_else(|| CoreError::Ssh("SFTP 上传失败".to_string())))
    }

    async fn sftp_upload_chunked(
        &self,
        server: &Server,
        local_path: &str,
        remote_path: &str,
        overwrite: bool,
        total_size: u64,
        digest_prefixed: &str,
        cancel: &CancellationToken,
    ) -> CoreResult<(ChunkedUploadSummary, u32, Vec<String>)> {
        let expected_sha256 = digest_prefixed
            .strip_prefix("sha256:")
            .unwrap_or(digest_prefixed)
            .to_ascii_lowercase();
        let (parent, base) = split_remote_path(remote_path);
        let stage_dir = build_chunk_stage_dir(&parent, &base, &expected_sha256);
        let assembled_tmp = if parent == "/" {
            format!("/.{base}.ssc-{}.tmp", Uuid::new_v4())
        } else {
            format!("{parent}/.{base}.ssc-{}.tmp", Uuid::new_v4())
        };
        let chunks = plan_chunks(total_size, CHUNKED_UPLOAD_PART_BYTES);
        let total_parts = chunks.len();

        // 1. Pre-flight check & upload each chunk, keeping a single SftpSession open across
        //    healthy chunks and only reopening on failure/reconnect.
        let (mut active_conn, mut active_sftp, mut last_latency_ms, mut last_secrets) = {
            let init_conn = self.connect(server, cancel).await?;
            let latency = init_conn.latency_ms;
            let secrets = init_conn.secrets.clone();
            let preflight_res: CoreResult<SftpSession> = async {
                let sftp = self.open_sftp_session(&init_conn.handle).await?;
                let exists = sftp
                    .try_exists(remote_path)
                    .await
                    .map_err(|e| CoreError::Ssh(format!("检查远程文件失败: {e}")))?;
                if exists && !overwrite {
                    let _ = sftp.close().await;
                    return Err(CoreError::Conflict(
                        "远程文件已存在，必须明确开启 overwrite 允许覆盖".to_string(),
                    ));
                }
                if !sftp.try_exists(&stage_dir).await.unwrap_or(false) {
                    sftp.create_dir(&stage_dir).await.map_err(|e| {
                        CoreError::Ssh(format!("无法创建远程分片临时目录 ({stage_dir}): {e}"))
                    })?;
                }
                Ok(sftp)
            }
            .await;
            match preflight_res {
                Ok(sftp) => (Some(init_conn), Some(sftp), latency, secrets),
                Err(e) => {
                    let mut secrets = secrets;
                    for s in &mut secrets {
                        zeroize::Zeroize::zeroize(s);
                    }
                    disconnect_and_zeroize(init_conn).await;
                    return Err(e);
                }
            }
        };
        let mut reused_parts = 0usize;
        let mut uploaded_parts = 0usize;
        let mut retried_attempts = 0usize;

        // 2. Upload each chunk with size-based resume + per-chunk retry & fresh SSH reconnect.
        for (idx, chunk) in chunks.iter().enumerate() {
            let part_name = format!("part-{idx:05}");
            let part_remote = format!("{stage_dir}/{part_name}");
            let part_tmp = format!("{stage_dir}/.{part_name}.writing");

            let mut part_done = false;
            let mut last_err: Option<CoreError> = None;

            for attempt in 0..=CHUNKED_UPLOAD_MAX_RETRIES {
                if cancel.is_cancelled() {
                    close_active_transfer(&mut active_sftp, &mut active_conn).await;
                    zeroize_secrets(&mut last_secrets);
                    return Err(CoreError::Cancelled);
                }

                if attempt > 0 {
                    retried_attempts += 1;
                    close_active_transfer(&mut active_sftp, &mut active_conn).await;
                    let backoff = Duration::from_secs(2u64.pow((attempt as u32).min(4)).min(15));
                    if let Err(e) = sleep_with_cancel(backoff, cancel).await {
                        zeroize_secrets(&mut last_secrets);
                        return Err(e);
                    }
                }

                if active_conn.is_none() {
                    match self.connect(server, cancel).await {
                        Ok(c) => {
                            last_latency_ms = c.latency_ms;
                            zeroize_secrets(&mut last_secrets);
                            last_secrets = c.secrets.clone();
                            active_conn = Some(c);
                        }
                        Err(e) => {
                            let retryable = is_retryable_transfer_error(&e);
                            last_err = Some(e);
                            if !retryable || attempt == CHUNKED_UPLOAD_MAX_RETRIES {
                                break;
                            }
                            continue;
                        }
                    }
                }

                if active_sftp.is_none() {
                    let handle = &active_conn.as_ref().expect("active_conn set").handle;
                    match self.open_sftp_session(handle).await {
                        Ok(sftp) => {
                            if !sftp.try_exists(&stage_dir).await.unwrap_or(false) {
                                let _ = sftp.create_dir(&stage_dir).await;
                            }
                            active_sftp = Some(sftp);
                        }
                        Err(e) => {
                            let retryable = is_retryable_transfer_error(&e);
                            last_err = Some(e);
                            if !retryable || attempt == CHUNKED_UPLOAD_MAX_RETRIES {
                                break;
                            }
                            continue;
                        }
                    }
                }

                let sftp = active_sftp.as_ref().expect("active_sftp set");
                let step_res: CoreResult<bool> = async {
                    if let Ok(remote_meta) = sftp.metadata(&part_remote).await {
                        if remote_meta.size == Some(chunk.len) {
                            return Ok(true);
                        }
                        let _ = sftp.remove_file(&part_remote).await;
                    }
                    let _ = sftp.remove_file(&part_tmp).await;

                    let mut src = tokio::fs::File::open(local_path).await?;
                    src.seek(std::io::SeekFrom::Start(chunk.offset)).await?;
                    let mut dst = sftp.create(&part_tmp).await.map_err(|e| {
                        CoreError::Ssh(format!(
                            "无法创建远程分片文件 ({part_name}): {e}"
                        ))
                    })?;

                    let mut remaining = chunk.len;
                    let mut buf = vec![0u8; SFTP_IO_BUFFER_BYTES];
                    let write_res: CoreResult<()> = async {
                        while remaining > 0 {
                            if cancel.is_cancelled() {
                                return Err(CoreError::Cancelled);
                            }
                            let want = remaining.min(buf.len() as u64) as usize;
                            let n = src.read(&mut buf[..want]).await?;
                            if n == 0 {
                                return Err(CoreError::Ssh(format!(
                                    "本机文件在读取分片 {part_name} 时提前结束"
                                )));
                            }
                            dst.write_all(&buf[..n]).await.map_err(|e| {
                                CoreError::Ssh(format!(
                                    "SFTP 写入分片 {}/{} 中断: {e}",
                                    idx + 1,
                                    total_parts
                                ))
                            })?;
                            remaining -= n as u64;
                        }
                        dst.shutdown().await.map_err(|e| {
                            CoreError::Ssh(format!(
                                "SFTP 刷盘分片 {}/{} 失败: {e}",
                                idx + 1,
                                total_parts
                            ))
                        })?;
                        Ok(())
                    }
                    .await;

                    drop(dst);
                    if let Err(err) = write_res {
                        let _ = sftp.remove_file(&part_tmp).await;
                        return Err(err);
                    }

                    if !matches!(sftp.posix_rename(&part_tmp, &part_remote).await, Ok(true)) {
                        let _ = sftp.remove_file(&part_remote).await;
                        if let Err(e) = sftp.rename(&part_tmp, &part_remote).await {
                            let _ = sftp.remove_file(&part_tmp).await;
                            return Err(CoreError::Ssh(format!(
                                "重命名分片 {}/{} 失败: {e}",
                                idx + 1,
                                total_parts
                            )));
                        }
                    }

                    Ok(false)
                }
                .await;

                match step_res {
                    Ok(reused) => {
                        if reused {
                            reused_parts += 1;
                        } else {
                            uploaded_parts += 1;
                        }
                        part_done = true;
                        break;
                    }
                    Err(e) => {
                        close_active_transfer(&mut active_sftp, &mut active_conn).await;
                        let retryable = is_retryable_transfer_error(&e);
                        last_err = Some(e);
                        if !retryable || attempt == CHUNKED_UPLOAD_MAX_RETRIES {
                            break;
                        }
                    }
                }
            }

            if !part_done {
                close_active_transfer(&mut active_sftp, &mut active_conn).await;
                zeroize_secrets(&mut last_secrets);
                let root = last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "未知错误".to_string());
                return Err(CoreError::Ssh(format!(
                    "分片上传在第 {}/{total_parts} 片连续重试失败（已保留远端已完成分片 {stage_dir}，重新发起同一文件上传将自动断点续传）: {root}",
                    idx + 1
                )));
            }
        }

        if let Some(sftp) = active_sftp.take() {
            let _ = sftp.close().await;
        }

        // 3. Reassemble chunks, verify size & SHA-256 on the remote host, and atomically move into place.
        let mut conn = match active_conn.take() {
            Some(c) => c,
            None => match self.connect(server, cancel).await {
                Ok(c) => c,
                Err(e) => {
                    zeroize_secrets(&mut last_secrets);
                    return Err(e);
                }
            },
        };
        let finalize_timeout = (300 + (total_size / (4 * 1024 * 1024)) as u32).clamp(300, 1800);
        let assemble_cmd = build_remote_assemble_command(
            &stage_dir,
            &assembled_tmp,
            remote_path,
            overwrite,
            total_parts,
            total_size,
            &expected_sha256,
        );
        let mut assemble_res = self
            .exec_raw(&conn.handle, &assemble_cmd, false, None, finalize_timeout, cancel)
            .await;
        if let Err(ref e) = assemble_res {
            if is_retryable_transfer_error(e) && !cancel.is_cancelled() {
                disconnect_and_zeroize(conn).await;
                match self.connect(server, cancel).await {
                    Ok(fresh) => {
                        conn = fresh;
                        assemble_res = self
                            .exec_raw(
                                &conn.handle,
                                &assemble_cmd,
                                false,
                                None,
                                finalize_timeout,
                                cancel,
                            )
                            .await;
                    }
                    Err(ce) => {
                        zeroize_secrets(&mut last_secrets);
                        return Err(CoreError::Ssh(format!(
                            "远端合并分片重连失败（临时分片保留于 {stage_dir}，重新发起上传将自动续传并合并）: {ce}"
                        )));
                    }
                }
            }
        }

        let finalize_out = match assemble_res {
            Ok(out) if out.exit_code == Some(0) => Ok(()),
            Ok(out) => {
                let detail = out.stderr.trim();
                let stdout_detail = out.stdout.trim();
                let combined = if !detail.is_empty() {
                    detail
                } else if !stdout_detail.is_empty() {
                    stdout_detail
                } else {
                    "未知合并错误"
                };
                if combined.contains("SSC_CONFLICT_EXISTS") {
                    Err(CoreError::Conflict(
                        "远程文件已存在，必须明确开启 overwrite 允许覆盖".to_string(),
                    ))
                } else if combined.contains("SSC_SHA256_UNAVAILABLE") {
                    Err(CoreError::Ssh(format!(
                        "远端缺少可用的 SHA-256 校验工具（sha256sum/shasum/openssl）或校验结果为空，已中止覆盖目标文件（临时分片保留于 {stage_dir}）: {combined}"
                    )))
                } else if combined.contains("SSC_SHA256_MISMATCH") {
                    // Clean up corrupted staging dir so a retry starts cleanly.
                    let cleanup = format!("rm -rf -- {}", quote_posix(&stage_dir));
                    let _ = self
                        .exec_raw(&conn.handle, &cleanup, false, None, 30, cancel)
                        .await;
                    Err(CoreError::Ssh(format!(
                        "分片合并后 SHA-256 校验不一致，已清理远端临时分片目录，请重试上传: {combined}"
                    )))
                } else {
                    Err(CoreError::Ssh(format!(
                        "远端合并分片失败（临时分片保留于 {stage_dir}）: {combined}"
                    )))
                }
            }
            Err(e) => Err(CoreError::Ssh(format!(
                "远端合并分片执行失败（临时分片保留于 {stage_dir}）: {e}"
            ))),
        };

        let _ = conn
            .handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
        zeroize_secrets(&mut conn.secrets);
        if let Err(e) = finalize_out {
            zeroize_secrets(&mut last_secrets);
            return Err(e);
        }

        Ok((
            ChunkedUploadSummary {
                total_parts,
                reused_parts,
                uploaded_parts,
                retried_attempts,
                expected_sha256,
            },
            last_latency_ms,
            last_secrets,
        ))
    }

    async fn sftp_upload(
        &self,
        handle: &client::Handle<SshClientHandler>,
        local_path: &str,
        remote_path: &str,
        overwrite: bool,
        cancel: &CancellationToken,
    ) -> CoreResult<()> {
        let sftp = self.open_sftp_session(handle).await?;

        let exists = sftp
            .try_exists(remote_path)
            .await
            .map_err(|e| CoreError::Ssh(format!("检查远程文件失败: {e}")))?;
        if exists && !overwrite {
            let _ = sftp.close().await;
            return Err(CoreError::Conflict(
                "远程文件已存在，必须明确开启 overwrite 允许覆盖".to_string(),
            ));
        }

        let (parent, base) = split_remote_path(remote_path);
        let temp_remote = if parent == "/" {
            format!("/.{base}.ssc-{}.tmp", Uuid::new_v4())
        } else {
            format!("{parent}/.{base}.ssc-{}.tmp", Uuid::new_v4())
        };

        let mut src = tokio::fs::File::open(local_path)
            .await
            .map_err(CoreError::Io)?;
        let mut dst = sftp
            .create(&temp_remote)
            .await
            .map_err(|e| CoreError::Ssh(format!("无法创建远程临时文件 ({temp_remote}): {e}")))?;

        let mut buf = vec![0u8; SFTP_IO_BUFFER_BYTES];
        let copy_res: CoreResult<()> = async {
            loop {
                if cancel.is_cancelled() {
                    return Err(CoreError::Cancelled);
                }
                let n = src.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                dst.write_all(&buf[..n])
                    .await
                    .map_err(|e| CoreError::Ssh(format!("SFTP 写入中断: {e}")))?;
            }
            dst.shutdown()
                .await
                .map_err(|e| CoreError::Ssh(format!("SFTP 刷盘失败: {e}")))?;
            Ok(())
        }
        .await;

        drop(dst);
        if let Err(err) = copy_res {
            let _ = sftp.remove_file(&temp_remote).await;
            let _ = sftp.close().await;
            return Err(err);
        }

        if !matches!(sftp.posix_rename(&temp_remote, remote_path).await, Ok(true)) {
            if overwrite && exists {
                let _ = sftp.remove_file(remote_path).await;
            }
            if let Err(e) = sftp.rename(&temp_remote, remote_path).await {
                let _ = sftp.remove_file(&temp_remote).await;
                let _ = sftp.close().await;
                return Err(CoreError::Ssh(format!("SFTP 原子重命名失败: {e}")));
            }
        }

        let _ = sftp.close().await;
        Ok(())
    }

    async fn sftp_download(
        &self,
        handle: &client::Handle<SshClientHandler>,
        remote_path: &str,
        local_path: &str,
        overwrite: bool,
        cancel: &CancellationToken,
    ) -> CoreResult<()> {
        let dst_path = Path::new(local_path);
        if !overwrite && dst_path.exists() {
            return Err(CoreError::Conflict(
                "本机目标文件已存在，必须明确开启 overwrite 允许覆盖".to_string(),
            ));
        }
        if let Some(parent) = dst_path.parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent).await?;
            }
        }

        let sftp = self.open_sftp_session(handle).await?;

        let mut src = sftp
            .open(remote_path)
            .await
            .map_err(|e| CoreError::Ssh(format!("打开远程文件 ({remote_path}) 失败: {e}")))?;

        let file_name = dst_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("download");
        let temp_local = dst_path.with_file_name(format!(".{file_name}.ssc-{}.tmp", Uuid::new_v4()));

        let mut dst = tokio::fs::File::create(&temp_local).await?;
        let mut buf = vec![0u8; SFTP_IO_BUFFER_BYTES];

        let dl_res: CoreResult<()> = async {
            loop {
                if cancel.is_cancelled() {
                    return Err(CoreError::Cancelled);
                }
                let n = src
                    .read(&mut buf)
                    .await
                    .map_err(|e| CoreError::Ssh(format!("SFTP 读取失败: {e}")))?;
                if n == 0 {
                    break;
                }
                dst.write_all(&buf[..n]).await?;
            }
            dst.flush().await?;
            Ok(())
        }
        .await;

        drop(dst);
        drop(src);
        let _ = sftp.close().await;

        if let Err(err) = dl_res {
            let _ = tokio::fs::remove_file(&temp_local).await;
            return Err(err);
        }

        if overwrite && dst_path.exists() {
            let _ = tokio::fs::remove_file(dst_path).await;
        }
        tokio::fs::rename(&temp_local, dst_path).await?;
        Ok(())
    }
}

struct RawExecOutput {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChunkSpec {
    offset: u64,
    len: u64,
}

struct ChunkedUploadSummary {
    total_parts: usize,
    reused_parts: usize,
    uploaded_parts: usize,
    retried_attempts: usize,
    expected_sha256: String,
}

fn build_sftp_config() -> SftpConfig {
    let mut cfg = SftpConfig::default();
    cfg.request_timeout_secs = SFTP_REQUEST_TIMEOUT_SECS;
    cfg.max_concurrent_writes = SFTP_MAX_CONCURRENT_WRITES;
    cfg.max_concurrent_reads = SFTP_MAX_CONCURRENT_READS;
    cfg.max_write_packet_len = SFTP_WRITE_PACKET_LEN;
    cfg
}

fn should_use_chunked_upload(total_size: u64) -> bool {
    total_size > CHUNKED_UPLOAD_THRESHOLD_BYTES
}

fn plan_chunks(total_size: u64, chunk_size: u64) -> Vec<ChunkSpec> {
    if total_size == 0 || chunk_size == 0 {
        return Vec::new();
    }
    let count = total_size.div_ceil(chunk_size) as usize;
    let mut parts = Vec::with_capacity(count);
    let mut offset = 0u64;
    while offset < total_size {
        let len = (total_size - offset).min(chunk_size);
        parts.push(ChunkSpec { offset, len });
        offset += len;
    }
    parts
}

fn split_remote_path(remote_path: &str) -> (String, String) {
    let remote_norm = remote_path.replace('\\', "/");
    match remote_norm.rfind('/') {
        Some(0) => ("/".to_string(), remote_norm[1..].to_string()),
        Some(idx) => (remote_norm[..idx].to_string(), remote_norm[idx + 1..].to_string()),
        None => (".".to_string(), remote_norm),
    }
}

fn build_chunk_stage_dir(parent: &str, base: &str, expected_sha256: &str) -> String {
    let digest_tag = &expected_sha256[..expected_sha256.len().min(16)];
    let safe_base: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    let suffix_hash = hex_encode(&Sha256::digest(base.as_bytes()))[..8].to_string();
    let dir_name = format!(".{safe_base}.{suffix_hash}.ssc-parts-{digest_tag}");
    if parent == "/" {
        format!("/{dir_name}")
    } else {
        format!("{parent}/{dir_name}")
    }
}

fn build_remote_assemble_command(
    stage_dir: &str,
    assembled_tmp: &str,
    remote_path: &str,
    overwrite: bool,
    total_parts: usize,
    expected_size: u64,
    expected_sha256: &str,
) -> String {
    let q_stage = quote_posix(stage_dir);
    let q_tmp = quote_posix(assembled_tmp);
    let q_dst = quote_posix(remote_path);
    let q_sha = quote_posix(expected_sha256);
    let overwrite_guard = if overwrite {
        String::new()
    } else {
        format!("if [ -e {q_dst} ]; then echo SSC_CONFLICT_EXISTS >&2; exit 3; fi; ")
    };
    let last_idx = total_parts.saturating_sub(1);
    let q_trap_cmd = quote_posix(&format!("rm -f -- {q_tmp}"));
    format!(
        "set -eu; \
         {overwrite_guard}\
         rm -f -- {q_tmp}; \
         trap {q_trap_cmd} EXIT; \
         i=0; \
         while [ \"$i\" -le {last_idx} ]; do \
           p=$(printf '%s/part-%05d' {q_stage} \"$i\"); \
           if [ ! -f \"$p\" ]; then echo \"SSC_MISSING_PART:$p\" >&2; exit 4; fi; \
           cat -- \"$p\" >> {q_tmp}; \
           i=$((i + 1)); \
         done; \
         actual_size=$(wc -c < {q_tmp} | tr -d '[:space:]'); \
         if [ \"$actual_size\" != \"{expected_size}\" ]; then \
           echo \"SSC_SIZE_MISMATCH:expected={expected_size}:actual=$actual_size\" >&2; exit 5; \
         fi; \
         if command -v sha256sum >/dev/null 2>&1; then \
           sha_raw=$(sha256sum < {q_tmp}); \
           actual_sha=$(printf '%s\\n' \"$sha_raw\" | awk '{{print $1}}'); \
         elif command -v shasum >/dev/null 2>&1; then \
           sha_raw=$(shasum -a 256 < {q_tmp}); \
           actual_sha=$(printf '%s\\n' \"$sha_raw\" | awk '{{print $1}}'); \
         elif command -v openssl >/dev/null 2>&1; then \
           sha_raw=$(openssl dgst -sha256 < {q_tmp}); \
           actual_sha=$(printf '%s\\n' \"$sha_raw\" | awk '{{print $NF}}'); \
         else \
           echo \"SSC_SHA256_UNAVAILABLE:no_tool\" >&2; exit 7; \
         fi; \
         if [ -z \"$actual_sha\" ]; then \
           echo \"SSC_SHA256_UNAVAILABLE:empty_digest\" >&2; exit 7; \
         fi; \
         if [ \"$actual_sha\" != {q_sha} ]; then \
           echo \"SSC_SHA256_MISMATCH:expected={expected_sha256}:actual=$actual_sha\" >&2; exit 6; \
         fi; \
         if [ -L {q_dst} ] || [ -e {q_dst} ]; then \
           if [ \"{overwrite_flag}\" = \"0\" ]; then echo SSC_CONFLICT_EXISTS >&2; exit 3; fi; \
         fi; \
         mv -f -- {q_tmp} {q_dst}; \
         trap - EXIT; \
         rm -rf -- {q_stage}",
        overwrite_flag = if overwrite { "1" } else { "0" }
    )
}

fn is_retryable_transfer_error(err: &CoreError) -> bool {
    match err {
        CoreError::Cancelled
        | CoreError::Conflict(_)
        | CoreError::InvalidInput(_)
        | CoreError::HostKeyRequired { .. }
        | CoreError::HostKeyChanged { .. } => false,
        CoreError::Timeout => true,
        CoreError::Ssh(msg) => {
            let lower = msg.to_ascii_lowercase();
            !(lower.contains("permission denied")
                || lower.contains("no such file")
                || lower.contains("身份认证被服务器拒绝"))
        }
        CoreError::Io(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
        ),
        _ => false,
    }
}

async fn sleep_with_cancel(dur: Duration, cancel: &CancellationToken) -> CoreResult<()> {
    tokio::select! {
        _ = cancel.cancelled() => Err(CoreError::Cancelled),
        _ = tokio::time::sleep(dur) => Ok(()),
    }
}

async fn disconnect_and_zeroize(mut conn: ConnectedSession) {
    let _ = conn
        .handle
        .disconnect(Disconnect::ByApplication, "", "en")
        .await;
    zeroize_secrets(&mut conn.secrets);
}

fn zeroize_secrets(secrets: &mut Vec<String>) {
    for s in secrets.iter_mut() {
        zeroize::Zeroize::zeroize(s);
    }
    secrets.clear();
}

async fn close_active_transfer(
    sftp: &mut Option<SftpSession>,
    conn: &mut Option<ConnectedSession>,
) {
    if let Some(session) = sftp.take() {
        let _ = session.close().await;
    }
    if let Some(c) = conn.take() {
        disconnect_and_zeroize(c).await;
    }
}

async fn authenticate_via_system_agent(
    handle: &mut client::Handle<SshClientHandler>,
    username: &str,
) -> Result<bool, String> {
    #[cfg(windows)]
    {
        let mut agent = AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent")
            .await
            .map_err(|e| {
                format!(
                    "无法连接 Windows OpenSSH Authentication Agent (\\\\.\\pipe\\openssh-ssh-agent): {e}"
                )
            })?;

        let identities = agent
            .request_identities()
            .await
            .map_err(|e| format!("读取 OpenSSH Agent 密钥列表失败: {e}"))?;

        if identities.is_empty() {
            return Err("OpenSSH Agent 中没有已加载的密钥，请先运行 ssh-add".to_string());
        }

        let rsa_hash = handle
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();

        for ident in identities {
            let pubkey = ident.public_key().into_owned();
            let hash_alg = if pubkey.algorithm().is_rsa() {
                rsa_hash
            } else {
                None
            };
            if let Ok(res) = handle
                .authenticate_publickey_with(username, pubkey, hash_alg, &mut agent)
                .await
            {
                if res.success() {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    #[cfg(unix)]
    {
        let mut agent = AgentClient::connect_env().await.map_err(|e| {
            format!(
                "无法连接系统 OpenSSH Agent（请确认 SSH_AUTH_SOCK 已就绪且已运行 ssh-add）: {e}"
            )
        })?;

        let identities = agent
            .request_identities()
            .await
            .map_err(|e| format!("读取 OpenSSH Agent 密钥列表失败: {e}"))?;

        if identities.is_empty() {
            return Err("OpenSSH Agent 中没有已加载的密钥，请先运行 ssh-add".to_string());
        }

        let rsa_hash = handle
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();

        for ident in identities {
            let pubkey = ident.public_key().into_owned();
            let hash_alg = if pubkey.algorithm().is_rsa() {
                rsa_hash
            } else {
                None
            };
            if let Ok(res) = handle
                .authenticate_publickey_with(username, pubkey, hash_alg, &mut agent)
                .await
            {
                if res.success() {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (handle, username);
        Err("当前系统暂不支持 OpenSSH Agent".to_string())
    }
}

pub fn compute_sha256_fingerprint(key: &PublicKeyOrCertificate) -> String {
    let pubkey = key.public_key();
    if let Ok(bytes) = pubkey.to_bytes() {
        let digest = Sha256::digest(&bytes);
        format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
    } else {
        pubkey.fingerprint(russh::keys::HashAlg::Sha256).to_string()
    }
}

fn build_remote_command(op: &ToolOperation) -> CoreResult<String> {
    if is_docker_operation(op) {
        return build_docker_command(op);
    }
    match op {
        ToolOperation::SystemSummary { .. } => Ok(
            "printf 'HOSTNAME='; hostname; printf 'UPTIME='; uptime -p; printf 'LOAD='; cat /proc/loadavg; printf 'MEMORY='; free -b; printf 'DISK='; df -B1 -x tmpfs -x devtmpfs".to_string(),
        ),
        ToolOperation::ProcessesList { limit, .. } => Ok(format!(
            "ps -eo pid,user,pcpu,pmem,etime,comm,args --sort=-pcpu | head -n {}",
            limit + 1
        )),
        ToolOperation::ServicesList { state, limit, .. } => Ok(format!(
            "systemctl list-units --type=service --state={} --no-pager --no-legend --plain | head -n {}",
            state.as_str(),
            limit
        )),
        ToolOperation::ServiceStatus { service, .. } => Ok(format!(
            "systemctl status --no-pager --full {}",
            quote_posix(service)
        )),
        ToolOperation::ServiceControl {
            service, action, ..
        } => Ok(format!("systemctl {} {}", action.as_str(), quote_posix(service))),
        ToolOperation::LogsQuery {
            unit,
            lines,
            since,
            query,
            ..
        } => {
            let mut parts = vec![
                "journalctl".to_string(),
                "--no-pager".to_string(),
                "--output=short-iso".to_string(),
                "-n".to_string(),
                lines.to_string(),
            ];
            if let Some(u) = unit.as_deref().filter(|s| !s.is_empty()) {
                parts.push("-u".to_string());
                parts.push(quote_posix(u));
            }
            if let Some(s) = since.as_deref().filter(|s| !s.is_empty()) {
                parts.push("--since".to_string());
                parts.push(quote_posix(s));
            }
            if let Some(q) = query.as_deref().filter(|s| !s.is_empty()) {
                parts.push("--grep".to_string());
                parts.push(quote_posix(q));
            }
            Ok(parts.join(" "))
        }
        ToolOperation::ShellExecute { command, .. } => Ok(command.clone()),
        _ => Err(CoreError::InvalidInput("不支持的远程命令类型".to_string())),
    }
}

pub fn parse_metrics_output(stdout: &str) -> Option<ServerMetrics> {
    let mut cpu1: Option<Vec<u64>> = None;
    let mut cpu2: Option<Vec<u64>> = None;
    let mut mem_pct: Option<f64> = None;
    let mut disk_pct: Option<f64> = None;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("CPU1=") {
            cpu1 = Some(
                rest.split_whitespace()
                    .filter_map(|s| s.parse::<u64>().ok())
                    .collect(),
            );
        } else if let Some(rest) = trimmed.strip_prefix("CPU2=") {
            cpu2 = Some(
                rest.split_whitespace()
                    .filter_map(|s| s.parse::<u64>().ok())
                    .collect(),
            );
        } else if let Some(rest) = trimmed.strip_prefix("MEM=") {
            let nums: Vec<f64> = rest
                .split_whitespace()
                .filter_map(|s| s.parse::<f64>().ok())
                .collect();
            if nums.len() == 2 && nums[1] > 0.0 {
                mem_pct = Some(((nums[0] / nums[1]) * 100.0).clamp(0.0, 100.0));
            }
        } else if let Some(rest) = trimmed.strip_prefix("DISK=") {
            let nums: Vec<f64> = rest
                .split_whitespace()
                .filter_map(|s| s.parse::<f64>().ok())
                .collect();
            if nums.len() == 2 && nums[1] > 0.0 {
                disk_pct = Some(((nums[0] / nums[1]) * 100.0).clamp(0.0, 100.0));
            }
        }
    }

    let cpu_pct = match (cpu1, cpu2) {
        (Some(v1), Some(v2)) if v1.len() >= 5 && v2.len() >= 5 => {
            let total1: u64 = v1.iter().sum();
            let total2: u64 = v2.iter().sum();
            let idle1 = v1[3] + v1[4];
            let idle2 = v2[3] + v2[4];
            let total_delta = total2.saturating_sub(total1);
            let idle_delta = idle2.saturating_sub(idle1);
            if total_delta > 0 {
                (((total_delta.saturating_sub(idle_delta)) as f64 / total_delta as f64) * 100.0)
                    .clamp(0.0, 100.0)
            } else {
                0.0
            }
        }
        _ => return None,
    };

    Some(ServerMetrics {
        cpu_percent: (cpu_pct * 10.0).round() / 10.0,
        memory_percent: (mem_pct? * 10.0).round() / 10.0,
        disk_percent: (disk_pct? * 10.0).round() / 10.0,
        sampled_at: Utc::now().to_rfc3339(),
    })
}

fn build_client_config() -> client::Config {
    let mut preferred = russh::Preferred::DEFAULT;

    let mut macs = preferred.mac.into_owned();
    for legacy_mac in [russh::mac::HMAC_SHA1_ETM, russh::mac::HMAC_SHA1] {
        if !macs.contains(&legacy_mac) {
            macs.push(legacy_mac);
        }
    }
    preferred.mac = Cow::Owned(macs);

    let mut kexes = preferred.kex.into_owned();
    let ext_pos = kexes
        .iter()
        .position(|k| {
            matches!(
                *k,
                russh::kex::EXTENSION_SUPPORT_AS_CLIENT
                    | russh::kex::EXTENSION_SUPPORT_AS_SERVER
                    | russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT
                    | russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER
            )
        })
        .unwrap_or(kexes.len());
    let mut tail_exts = kexes.split_off(ext_pos);
    for extra_kex in [
        russh::kex::ECDH_SHA2_NISTP256,
        russh::kex::ECDH_SHA2_NISTP384,
        russh::kex::ECDH_SHA2_NISTP521,
        russh::kex::DH_G14_SHA1,
        russh::kex::DH_GEX_SHA1,
        russh::kex::DH_G1_SHA1,
    ] {
        if !kexes.contains(&extra_kex) {
            kexes.push(extra_kex);
        }
    }
    kexes.append(&mut tail_exts);
    preferred.kex = Cow::Owned(kexes);

    let mut ciphers = preferred.cipher.into_owned();
    for extra_cipher in [
        russh::cipher::AES_128_GCM,
        russh::cipher::AES_256_CBC,
        russh::cipher::AES_192_CBC,
        russh::cipher::AES_128_CBC,
    ] {
        if !ciphers.contains(&extra_cipher) {
            ciphers.push(extra_cipher);
        }
    }
    preferred.cipher = Cow::Owned(ciphers);

    let mut cfg = client::Config::default();
    cfg.preferred = preferred;
    cfg.inactivity_timeout = Some(Duration::from_secs(180));
    cfg.keepalive_interval = Some(Duration::from_secs(15));
    cfg.keepalive_max = 6;
    cfg.window_size = 4 * 1024 * 1024;
    cfg.nodelay = true;
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_config_appends_legacy_algorithms_after_modern_defaults() {
        let cfg = build_client_config();

        let macs: Vec<&str> = cfg.preferred.mac.iter().map(|m| m.as_ref()).collect();
        let sha256_idx = macs
            .iter()
            .position(|&m| m == "hmac-sha2-256")
            .expect("hmac-sha2-256 present");
        let sha1_etm_idx = macs
            .iter()
            .position(|&m| m == "hmac-sha1-etm@openssh.com")
            .expect("hmac-sha1-etm@openssh.com present");
        let sha1_idx = macs
            .iter()
            .position(|&m| m == "hmac-sha1")
            .expect("hmac-sha1 present");
        assert!(sha256_idx < sha1_etm_idx);
        assert!(sha1_etm_idx < sha1_idx);

        let kexes: Vec<&str> = cfg.preferred.kex.iter().map(|k| k.as_ref()).collect();
        let curve_idx = kexes
            .iter()
            .position(|&k| k == "curve25519-sha256")
            .expect("curve25519-sha256 present");
        let dh_sha1_idx = kexes
            .iter()
            .position(|&k| k == "diffie-hellman-group14-sha1")
            .expect("diffie-hellman-group14-sha1 present");
        let strict_ext_idx = kexes
            .iter()
            .position(|&k| k == "kex-strict-c-v00@openssh.com")
            .expect("strict kex extension preserved");
        assert!(curve_idx < dh_sha1_idx);
        assert!(dh_sha1_idx < strict_ext_idx);

        let ciphers: Vec<&str> = cfg.preferred.cipher.iter().map(|c| c.as_ref()).collect();
        let ctr_idx = ciphers
            .iter()
            .position(|&c| c == "aes128-ctr")
            .expect("aes128-ctr present");
        let cbc_idx = ciphers
            .iter()
            .position(|&c| c == "aes256-cbc")
            .expect("aes256-cbc present");
        assert!(ctr_idx < cbc_idx);
        assert_eq!(cfg.inactivity_timeout, Some(Duration::from_secs(180)));
        assert_eq!(cfg.keepalive_max, 6);
        assert_eq!(cfg.window_size, 4 * 1024 * 1024);
    }

    #[test]
    fn sftp_config_raises_request_timeout_and_pipelining() {
        let cfg = build_sftp_config();
        assert_eq!(cfg.request_timeout_secs, 120);
        assert_eq!(cfg.max_concurrent_writes, 32);
        assert_eq!(cfg.max_concurrent_reads, 32);
    }

    #[test]
    fn chunked_upload_threshold_and_plan_cover_exact_boundaries() {
        assert!(!should_use_chunked_upload(0));
        assert!(!should_use_chunked_upload(CHUNKED_UPLOAD_THRESHOLD_BYTES));
        assert!(should_use_chunked_upload(CHUNKED_UPLOAD_THRESHOLD_BYTES + 1));

        assert!(plan_chunks(0, 16).is_empty());
        assert_eq!(
            plan_chunks(32, 16),
            vec![
                ChunkSpec { offset: 0, len: 16 },
                ChunkSpec { offset: 16, len: 16 },
            ]
        );
        let size_130m = 130 * 1024 * 1024;
        let parts = plan_chunks(size_130m, CHUNKED_UPLOAD_PART_BYTES);
        assert_eq!(parts.len(), 9);
        assert_eq!(parts.iter().map(|p| p.len).sum::<u64>(), size_130m);
        assert_eq!(parts[0], ChunkSpec { offset: 0, len: 16 * 1024 * 1024 });
        assert_eq!(parts[8], ChunkSpec { offset: 128 * 1024 * 1024, len: 2 * 1024 * 1024 });
    }

    #[test]
    fn chunk_stage_dir_is_deterministic_and_handles_special_names() {
        let (p1, b1) = split_remote_path("/data/my app/pkg (1).tar.gz");
        assert_eq!(p1, "/data/my app");
        assert_eq!(b1, "pkg (1).tar.gz");
        let sha = "abcdef0123456789fedcba9876543210";
        let d1 = build_chunk_stage_dir(&p1, &b1, sha);
        let d2 = build_chunk_stage_dir(&p1, &b1, sha);
        assert_eq!(d1, d2);
        assert!(d1.starts_with("/data/my app/."));
        assert!(d1.ends_with(".ssc-parts-abcdef0123456789"));

        let (pr, br) = split_remote_path("/rootfile.bin");
        assert_eq!(pr, "/");
        assert_eq!(br, "rootfile.bin");
        assert!(build_chunk_stage_dir(&pr, &br, sha).starts_with("/.rootfile.bin."));
        assert!(!build_chunk_stage_dir(&pr, &br, sha).starts_with("//"));
    }

    #[test]
    fn remote_assemble_command_guards_overwrite_size_and_sha256() {
        let cmd_no_ow = build_remote_assemble_command(
            "/tmp/.a'b.ssc-parts-1234",
            "/tmp/.a'b.ssc-tmp",
            "/tmp/a'b.bin",
            false,
            3,
            999,
            "deadbeef",
        );
        assert!(cmd_no_ow.contains("SSC_CONFLICT_EXISTS"));
        assert!(cmd_no_ow.contains("SSC_MISSING_PART"));
        assert!(cmd_no_ow.contains("SSC_SIZE_MISMATCH"));
        assert!(cmd_no_ow.contains("SSC_SHA256_MISMATCH"));
        assert!(cmd_no_ow.contains("SSC_SHA256_UNAVAILABLE:no_tool"));
        assert!(cmd_no_ow.contains("SSC_SHA256_UNAVAILABLE:empty_digest"));
        assert!(!cmd_no_ow.contains("if [ -n \"$actual_sha\" ]"));
        assert!(cmd_no_ow.contains("while [ \"$i\" -le 2 ]"));
        assert!(cmd_no_ow.contains("sha256sum"));
        assert!(cmd_no_ow.contains("shasum -a 256"));
        assert!(cmd_no_ow.contains("openssl dgst -sha256"));
        assert!(cmd_no_ow.contains("rm -rf --"));

        let cmd_ow = build_remote_assemble_command(
            "/tmp/.stage",
            "/tmp/.tmp",
            "/tmp/out.bin",
            true,
            2,
            100,
            "deadbeef",
        );
        assert!(!cmd_ow.starts_with("set -eu; if [ -e"));
        assert!(cmd_ow.contains("[ \"1\" = \"0\" ]"));
    }

    #[test]
    fn retryable_transfer_error_classifies_auth_and_conflict_as_fatal() {
        assert!(is_retryable_transfer_error(&CoreError::Timeout));
        assert!(is_retryable_transfer_error(&CoreError::Ssh(
            "SFTP 写入分片 3/9 中断: Timeout".to_string()
        )));
        assert!(!is_retryable_transfer_error(&CoreError::Cancelled));
        assert!(!is_retryable_transfer_error(&CoreError::Conflict(
            "exists".to_string()
        )));
        assert!(!is_retryable_transfer_error(&CoreError::Ssh(
            "Permission denied".to_string()
        )));
        assert!(!is_retryable_transfer_error(&CoreError::Ssh(
            "SSH 身份认证被服务器拒绝，请检查用户名或密钥/密码".to_string()
        )));
    }
}
