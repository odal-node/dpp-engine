//! Stopping a server process without cutting off what it is doing.
//!
//! Docker, systemd and Kubernetes all stop a process the same way: SIGTERM, a
//! wait, then SIGKILL. A process that handles neither loses whatever it was in
//! the middle of. In a container it also always waits out the timeout, because it
//! runs as PID 1, and Linux does not apply a signal's default action to PID 1.

use std::fmt::Display;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

/// How long a process may go on working once it has been asked to stop.
///
/// Below the 10 seconds Docker waits by default before it kills a container, so
/// that the process ends by itself and says what it left unfinished.
pub const STOP_LIMIT: Duration = Duration::from_secs(8);

/// Cancel `stop` when the process is asked to stop, by SIGTERM or by Ctrl-C.
///
/// From this call on neither signal ends the process by itself. So call it right
/// before [`finish_within`], which acts on the token, and after everything a start-up
/// may wait for: a database that does not answer would otherwise hold the process
/// past every request to stop.
///
/// # Errors
///
/// If the signal handlers cannot be installed.
pub fn cancel_on_signal(stop: &CancellationToken) -> std::io::Result<()> {
    let asked = stop.clone();

    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        tokio::spawn(async move {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
            tracing::info!("asked to stop, finishing what is in progress");
            asked.cancel();
        });
    }
    #[cfg(not(unix))]
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            tracing::info!("asked to stop, finishing what is in progress");
            asked.cancel();
        }
    });

    Ok(())
}

/// Run `work` to its end, but for no longer than `limit` after `stop` is
/// cancelled.
///
/// `work` is expected to end by itself soon after `stop`. The limit is for the
/// part nobody here controls: a client that keeps its connection open, or a
/// remote service that does not answer. Running into it is logged and is not an
/// error, because the process was asked to stop and is stopping.
///
/// # Errors
///
/// Whatever `work` returns.
pub async fn finish_within<E: Display>(
    limit: Duration,
    stop: &CancellationToken,
    work: impl Future<Output = Result<(), E>>,
) -> Result<(), E> {
    let out_of_time = async {
        stop.cancelled().await;
        tokio::time::sleep(limit).await;
    };
    tokio::select! {
        ended = work => ended,
        () = out_of_time => {
            tracing::warn!(
                limit_secs = limit.as_secs(),
                "stopping with work still in progress"
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_millis(200);

    /// The limit counts from the request to stop, not from the start: a server
    /// runs for months before it.
    #[tokio::test]
    async fn work_is_not_limited_until_a_stop_is_asked_for() {
        let stop = CancellationToken::new();
        let work = async {
            tokio::time::sleep(LIMIT * 3).await;
            Err::<(), _>("ended by itself")
        };
        assert_eq!(
            finish_within(LIMIT, &stop, work).await,
            Err("ended by itself")
        );
    }

    #[tokio::test]
    async fn work_that_never_ends_is_left_at_the_limit() {
        let stop = CancellationToken::new();
        stop.cancel();
        let asked = std::time::Instant::now();
        let work = std::future::pending::<Result<(), String>>();
        assert_eq!(finish_within(LIMIT, &stop, work).await, Ok(()));
        assert!(asked.elapsed() >= LIMIT, "cut off before the limit");
    }
}
