use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures::stream::{FuturesUnordered, StreamExt};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::db::AppDatabase;
use crate::models::HostKeyStatus;
use crate::ssh::SshService;

pub struct MetricsScheduler {
    db: Arc<AppDatabase>,
    ssh: Arc<SshService>,
    window_visible: AtomicBool,
    wake_notify: Notify,
    shutdown: CancellationToken,
}

impl MetricsScheduler {
    pub fn new(db: Arc<AppDatabase>, ssh: Arc<SshService>) -> Arc<Self> {
        Self::new_with_startup_delay(db, ssh, Duration::from_secs(2))
    }

    pub fn new_with_startup_delay(
        db: Arc<AppDatabase>,
        ssh: Arc<SshService>,
        startup_delay: Duration,
    ) -> Arc<Self> {
        let sched = Arc::new(Self {
            db,
            ssh,
            window_visible: AtomicBool::new(true),
            wake_notify: Notify::new(),
            shutdown: CancellationToken::new(),
        });

        let runner = Arc::clone(&sched);
        tokio::spawn(async move {
            if !startup_delay.is_zero() {
                // Brief startup delay so main window paints instantly before SSH probes start.
                tokio::select! {
                    _ = runner.shutdown.cancelled() => return,
                    _ = tokio::time::sleep(startup_delay) => {}
                }
            }
            runner.run_loop().await;
        });

        sched
    }

    pub fn set_window_visible(&self, visible: bool) {
        let prev = self.window_visible.swap(visible, Ordering::SeqCst);
        if !prev && visible {
            if self
                .db
                .get_raw_settings()
                .is_ok_and(|s| s.refresh_interval_seconds > 0)
            {
                self.wake_notify.notify_one();
            }
        }
    }

    pub fn notify_settings_changed(&self) {
        self.wake_notify.notify_one();
    }

    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }

    async fn run_loop(&self) {
        loop {
            if self.shutdown.is_cancelled() {
                break;
            }

            let settings = match self.db.get_raw_settings() {
                Ok(s) => s,
                Err(_) => {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    continue;
                }
            };

            let visible = self.window_visible.load(Ordering::SeqCst);
            let schedule = compute_probe_schedule(
                visible,
                settings.refresh_interval_seconds,
                settings.failure_alerts_enabled,
            );

            let Some((dur, collect_metrics)) = schedule else {
                tokio::select! {
                    _ = self.shutdown.cancelled() => break,
                    _ = self.wake_notify.notified() => continue,
                }
            };

            self.probe_trusted_servers(collect_metrics).await;

            // Re-check before sleeping in case settings were switched to disabled mid-probe.
            if self
                .db
                .get_raw_settings()
                .is_ok_and(|s| s.refresh_interval_seconds == 0)
            {
                continue;
            }

            tokio::select! {
                _ = self.shutdown.cancelled() => break,
                _ = self.wake_notify.notified() => {}
                _ = tokio::time::sleep(dur) => {}
            }
        }
    }

    async fn probe_trusted_servers(&self, collect_metrics: bool) {
        let servers = match self.db.list_servers() {
            Ok(list) => list,
            Err(_) => return,
        };

        // Only probe servers whose host key has already been trusted by the user.
        let trusted: Vec<_> = servers
            .into_iter()
            .filter(|s| s.host_key_status == HostKeyStatus::Trusted)
            .collect();

        if trusted.is_empty() {
            return;
        }

        self.run_probe_batch(trusted, collect_metrics).await;
    }

    async fn run_probe_batch(&self, trusted: Vec<crate::models::Server>, collect_metrics: bool) {

        // Re-check right before spawning any SSH connection so toggling auto-refresh off
        // cannot slip a single stray probe onto the wire.
        if self
            .db
            .get_raw_settings()
            .is_ok_and(|s| s.refresh_interval_seconds == 0)
        {
            return;
        }

        let batch_cancel = self.shutdown.child_token();
        let mut pool = FuturesUnordered::new();
        'outer: for server in trusted {
            if self.shutdown.is_cancelled()
                || self
                    .db
                    .get_raw_settings()
                    .is_ok_and(|s| s.refresh_interval_seconds == 0)
            {
                batch_cancel.cancel();
                break;
            }
            let ssh = Arc::clone(&self.ssh);
            let cancel = batch_cancel.child_token();
            pool.push(async move {
                let _ = ssh
                    .probe_server_with_cancel(&server, collect_metrics, cancel)
                    .await;
            });
            while pool.len() >= 4 {
                tokio::select! {
                    _ = self.shutdown.cancelled() => {
                        batch_cancel.cancel();
                        break 'outer;
                    }
                    _ = self.wake_notify.notified() => {
                        if self
                            .db
                            .get_raw_settings()
                            .is_ok_and(|s| s.refresh_interval_seconds == 0)
                        {
                            batch_cancel.cancel();
                            break 'outer;
                        }
                    }
                    _ = pool.next() => {}
                }
            }
        }
        if batch_cancel.is_cancelled() {
            return;
        }
        while !pool.is_empty() {
            tokio::select! {
                _ = self.shutdown.cancelled() => {
                    batch_cancel.cancel();
                    break;
                }
                _ = self.wake_notify.notified() => {
                    if self
                        .db
                        .get_raw_settings()
                        .is_ok_and(|s| s.refresh_interval_seconds == 0)
                    {
                        batch_cancel.cancel();
                        break;
                    }
                }
                item = pool.next() => {
                    if item.is_none() {
                        break;
                    }
                }
            }
        }
    }
}

fn compute_probe_schedule(
    visible: bool,
    refresh_interval_seconds: u32,
    failure_alerts_enabled: bool,
) -> Option<(Duration, bool)> {
    if refresh_interval_seconds == 0 {
        return None;
    }

    if visible {
        // Enforce >= 10s remote SSH probe throttle even if UI refresh is 3s/5s.
        Some((
            Duration::from_secs((refresh_interval_seconds as u64).max(10)),
            true,
        ))
    } else if failure_alerts_enabled {
        Some((Duration::from_secs(60), false))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_auto_refresh_never_schedules_probes() {
        assert_eq!(compute_probe_schedule(true, 0, true), None);
        assert_eq!(compute_probe_schedule(true, 0, false), None);
        assert_eq!(compute_probe_schedule(false, 0, true), None);
        assert_eq!(compute_probe_schedule(false, 0, false), None);
    }

    #[test]
    fn visible_window_throttles_probe_interval_and_collects_metrics() {
        assert_eq!(
            compute_probe_schedule(true, 3, true),
            Some((Duration::from_secs(10), true))
        );
        assert_eq!(
            compute_probe_schedule(true, 5, false),
            Some((Duration::from_secs(10), true))
        );
        assert_eq!(
            compute_probe_schedule(true, 30, true),
            Some((Duration::from_secs(30), true))
        );
    }

    #[test]
    fn hidden_window_only_probes_when_failure_alerts_enabled() {
        assert_eq!(
            compute_probe_schedule(false, 5, true),
            Some((Duration::from_secs(60), false))
        );
        assert_eq!(compute_probe_schedule(false, 5, false), None);
    }

    #[tokio::test]
    async fn cancelling_auto_refresh_mid_probe_aborts_pending_targets() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use crate::events::NoopEventSink;
        use crate::models::{
            ControlMode, ServerCreateRequest, SettingsUpdateRequest, SshAuthentication,
        };
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let accept_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                held.push(sock);
            }
        });

        let db = AppDatabase::in_memory_for_test().unwrap();
        db.update_raw_settings(&SettingsUpdateRequest {
            refresh_interval_seconds: Some(10),
            failure_alerts_enabled: Some(true),
            ..Default::default()
        })
        .unwrap();

        // Create 6 trusted servers pointing to a hanging TCP socket (max concurrency = 4).
        for i in 0..6 {
            let srv = db
                .create_server(ServerCreateRequest {
                    name: format!("hang-{i}"),
                    host: "127.0.0.1".to_string(),
                    port,
                    username: "ops".to_string(),
                    environment: "测试".to_string(),
                    control_mode: ControlMode::Direct,
                    authentication: SshAuthentication::Password {
                        password: "pw".to_string(),
                    },
                    sudo_password: None,
                })
                .unwrap();
            db.set_trusted_host_key_direct(&srv.id, Some("SHA256:FAKE"))
                .unwrap();
        }

        let ssh = SshService::new(Arc::clone(&db), Arc::new(NoopEventSink));
        let sched = MetricsScheduler::new_with_startup_delay(
            Arc::clone(&db),
            ssh,
            Duration::from_millis(10),
        );

        tokio::time::sleep(Duration::from_millis(120)).await;
        // Toggle auto-refresh off while the first 4 probes are hanging.
        db.update_raw_settings(&SettingsUpdateRequest {
            refresh_interval_seconds: Some(0),
            ..Default::default()
        })
        .unwrap();
        sched.notify_settings_changed();
        tokio::time::sleep(Duration::from_millis(150)).await;

        sched.shutdown();
        accept_task.abort();
        // Remaining 2 servers must never be dialed once auto-refresh was turned off.
        assert!(hits.load(Ordering::SeqCst) <= 4);
    }

    #[tokio::test]
    async fn non_disabling_settings_notify_keeps_probe_concurrency_bounded() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use crate::events::NoopEventSink;
        use crate::models::{
            ControlMode, ServerCreateRequest, SettingsUpdateRequest, SshAuthentication,
        };
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let accept_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                held.push(sock);
            }
        });

        let db = AppDatabase::in_memory_for_test().unwrap();
        db.update_raw_settings(&SettingsUpdateRequest {
            refresh_interval_seconds: Some(10),
            failure_alerts_enabled: Some(true),
            ..Default::default()
        })
        .unwrap();

        for i in 0..6 {
            let srv = db
                .create_server(ServerCreateRequest {
                    name: format!("cap-{i}"),
                    host: "127.0.0.1".to_string(),
                    port,
                    username: "ops".to_string(),
                    environment: "测试".to_string(),
                    control_mode: ControlMode::Direct,
                    authentication: SshAuthentication::Password {
                        password: "pw".to_string(),
                    },
                    sudo_password: None,
                })
                .unwrap();
            db.set_trusted_host_key_direct(&srv.id, Some("SHA256:FAKE"))
                .unwrap();
        }

        let ssh = SshService::new(Arc::clone(&db), Arc::new(NoopEventSink));
        let sched = MetricsScheduler::new_with_startup_delay(
            Arc::clone(&db),
            ssh,
            Duration::from_millis(10),
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while hits.load(Ordering::SeqCst) < 4 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(hits.load(Ordering::SeqCst), 4);

        // Non-zero settings changes must wake without pushing extra probes past concurrency 4.
        db.update_raw_settings(&SettingsUpdateRequest {
            refresh_interval_seconds: Some(30),
            ..Default::default()
        })
        .unwrap();
        for _ in 0..3 {
            sched.notify_settings_changed();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;

        sched.shutdown();
        accept_task.abort();
        assert_eq!(hits.load(Ordering::SeqCst), 4);
    }
}
