//! The S3 server the suites that need one test against: the pinned image, and a
//! shared server or a container of the test's own. It holds no bucket, so each
//! suite names its own.

// Each suite uses its own part of this.
#![allow(dead_code)]

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{Host, ports::ContainerPort},
    runners::AsyncRunner,
};

/// The S3 server build every path here tests against.
///
/// One constant so the shared server CI starts and the container started here
/// locally cannot drift onto different releases. A suite that runs against one
/// server in CI and a different one on a developer machine proves less than it
/// looks like it does. `scripts/start-s3-test-server.sh` pins the same pair for
/// CI, and the two must move together.
///
/// **RustFS, because MinIO can no longer be pulled.** `docker.io/minio/minio` was
/// removed, and on 2026-09-24 `quay.io/minio/minio` stopped granting anonymous
/// pulls: the registry hands out a token whose `access` carries no actions,
/// while a control repository on the same registry grants `pull`. RustFS is an
/// Apache-2.0 S3 server configured the way MinIO was, and it enforces bucket
/// policies, which `snapshot_static_tier.rs` depends on, and a mock that
/// ignored them would pass while proving nothing.
const S3_IMAGE: (&str, &str) = ("rustfs/rustfs", "1.0.0");

/// Point this at a running S3 server and the suites use it instead of starting a
/// container per test.
///
/// # Why this exists
///
/// A container per test spends nearly all its time starting, which is not
/// something the test body controls, and that put the back-up tests within a
/// second of CI's slow-test budget: they crossed it whenever the runner was
/// busy, in a different combination each run. An exemption from the budget would
/// have been the wrong answer, because nothing constrains these tests to a
/// server each. The only name they shared was the bucket, and that is per test.
///
/// Sharing in-process is not available: nextest runs each test in its own
/// process, so a `OnceLock` holding a container is one container per test again.
/// The server therefore has to outlive the test process and be found through the
/// environment, the same arrangement `ODAL_TEST_PG_ADMIN_URL` uses for
/// Postgres.
///
/// Unset, every test starts its own container, so a bare `cargo test` needs no
/// orchestration.
const SHARED_ENDPOINT_ENV: &str = "ODAL_TEST_S3_ENDPOINT";

/// The shared server's key pair, read beside [`SHARED_ENDPOINT_ENV`]. Whoever
/// starts that server generates the pair; none is written into these files.
const SHARED_ACCESS_KEY_ENV: &str = "ODAL_TEST_S3_ACCESS_KEY";
const SHARED_SECRET_KEY_ENV: &str = "ODAL_TEST_S3_SECRET_KEY";

/// An S3 server to talk to, and the key pair that authenticates to it.
pub struct S3Server {
    /// Held only on the container path: dropping it stops the container.
    /// `None` when the endpoint came from the environment, where the server
    /// outlives every test process and is not a test's to stop.
    _container: Option<ContainerAsync<GenericImage>>,
    pub endpoint: String,
    pub access_key: String,
    pub secret_key: String,
}

impl S3Server {
    pub async fn start() -> S3Server {
        if let Some(endpoint) = std::env::var(SHARED_ENDPOINT_ENV)
            .ok()
            .filter(|s| !s.is_empty())
        {
            return S3Server {
                _container: None,
                endpoint,
                access_key: shared_key(SHARED_ACCESS_KEY_ENV),
                secret_key: shared_key(SHARED_SECRET_KEY_ENV),
            };
        }

        // A fresh pair for a container that lives as long as this test, so no
        // reusable credential is written down anywhere.
        let access_key = uuid::Uuid::new_v4().simple().to_string();
        let secret_key = uuid::Uuid::new_v4().simple().to_string();

        // The image's default command runs the server on `/data`. RustFS fetches
        // `version.rustfs.com` at every start, and `RUSTFS_CHECK_UPDATES=false`
        // does not stop it in this release: measured, not assumed. Resolving the
        // host to loopback does: a test double has no business reaching the
        // network.
        let image = GenericImage::new(S3_IMAGE.0, S3_IMAGE.1)
            .with_exposed_port(ContainerPort::Tcp(9000))
            .with_env_var("RUSTFS_ACCESS_KEY", access_key.clone())
            .with_env_var("RUSTFS_SECRET_KEY", secret_key.clone())
            .with_host(
                "version.rustfs.com",
                Host::Addr(std::net::Ipv4Addr::LOCALHOST.into()),
            );

        let container = image.start().await.expect("start the S3 server container");
        let port = container
            .get_host_port_ipv4(9000)
            .await
            .expect("S3 server mapped port");
        let endpoint = format!("http://127.0.0.1:{port}");
        wait_until_ready(&endpoint).await;

        S3Server {
            _container: Some(container),
            endpoint,
            access_key,
            secret_key,
        }
    }

    /// An SDK client holding the server's credentials.
    pub fn client(&self) -> aws_sdk_s3::Client {
        let credentials = aws_sdk_s3::config::Credentials::new(
            self.access_key.clone(),
            self.secret_key.clone(),
            None,
            None,
            "static",
        );
        let conf = aws_sdk_s3::config::Builder::new()
            .credentials_provider(credentials)
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .behavior_version(aws_sdk_s3::config::BehaviorVersion::latest())
            .endpoint_url(self.endpoint.clone())
            .force_path_style(true)
            .build();
        aws_sdk_s3::Client::from_conf(conf)
    }
}

/// Give `bucket` the policy of the production snapshot bucket: anyone may `GetObject`, nothing else.
pub async fn allow_anonymous_reads(client: &aws_sdk_s3::Client, bucket: &str) {
    let policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow",
            "Principal":{{"AWS":["*"]}},"Action":["s3:GetObject"],
            "Resource":["arn:aws:s3:::{bucket}/*"]}}]}}"#
    );
    client
        .put_bucket_policy()
        .bucket(bucket)
        .policy(policy)
        .send()
        .await
        .expect("make the bucket publicly readable");
}

/// A required variable of the shared-server arrangement, or a panic that says
/// which one is missing.
fn shared_key(name: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| panic!("{SHARED_ENDPOINT_ENV} is set, so {name} must be too"))
}

/// Poll the server's readiness route until it answers, for at most 30 seconds.
///
/// Readiness, not liveness: a server can be up before its storage is, and the
/// first thing every test does is create a bucket. Each probe carries its own
/// timeout, because a server that accepts a connection and never answers would
/// otherwise hold a single probe past any deadline. Not a log-line wait: RustFS
/// writes its log to a file inside the container, so nothing on stdout or
/// stderr marks the moment it starts serving.
async fn wait_until_ready(endpoint: &str) {
    let url = format!("{endpoint}/health/ready");
    let probe = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(2))
        .build()
        .expect("probe client");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    while tokio::time::Instant::now() < deadline {
        if let Ok(r) = probe.get(&url).send().await
            && r.status().is_success()
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    panic!("the S3 server at {endpoint} was not ready within 30s");
}
