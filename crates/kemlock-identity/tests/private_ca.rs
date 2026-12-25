//! A provider whose certificate comes from a private authority, as many at home do: the server
//! trusts it when the machine does.

use kemlock_app::sso::model::AuthorizationRequest;
use kemlock_app::sso::{ClientConfig, OidcProvider};
use kemlock_identity::OidcClient;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

const ISSUER: &str = "KEMLOCK_TEST_ISSUER";

/// Asks the provider for its discovery document. The test below runs it in a process of its own,
/// because the machine's authorities are read from that process's environment.
#[tokio::test]
#[ignore = "run by a_private_authority_is_trusted_when_the_machine_trusts_it"]
async fn ask_the_provider() {
    let config = ClientConfig {
        issuer: std::env::var(ISSUER).expect("the test above names the provider"),
        client_id: "kemlock".to_owned(),
        client_secret: None,
        scopes: Vec::new(),
    };
    let request = AuthorizationRequest {
        state: "state".to_owned(),
        nonce: "nonce".to_owned(),
        code_verifier: "verifier".to_owned(),
        redirect_uri: "https://kemlock.test/kem/v1/auth/sso/callback".to_owned(),
    };
    // The provider hangs up after the handshake, which is all the test looks at.
    let _ = OidcClient::new()
        .expect("the client builds")
        .authorization_url(&config, &request)
        .await;
}

/// Whether a server that trusts the authority in the file `trusted` finishes a TLS handshake with a
/// provider whose certificate `home.pem` signed.
async fn shakes_hands(trusted: &str) -> bool {
    let certificate: &[u8] = include_bytes!("private_ca/localhost.der");
    let key: &[u8] = include_bytes!("private_ca/localhost.key.der");
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate)],
            PrivateKeyDer::Pkcs8(key.into()),
        )
        .expect("a server configuration");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let port = listener.local_addr().expect("an address").port();

    let mut child = Command::new(std::env::current_exe().expect("this program"))
        .args(["--ignored", "--exact", "ask_the_provider"])
        .env(ISSUER, format!("https://localhost:{port}"))
        .env(
            "SSL_CERT_FILE",
            format!("{}/tests/private_ca/{trusted}", env!("CARGO_MANIFEST_DIR")),
        )
        .env_remove("SSL_CERT_DIR")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the child starts");
    let handshake = tokio::time::timeout(Duration::from_secs(20), async {
        let (stream, _) = listener.accept().await.expect("a connection");
        TlsAcceptor::from(Arc::new(config)).accept(stream).await
    })
    .await
    .expect("the child connects");
    child.kill().ok();
    child.wait().expect("the child ends");
    handshake.is_ok()
}

#[tokio::test]
async fn a_private_authority_is_trusted_when_the_machine_trusts_it() {
    assert!(shakes_hands("home.pem").await, "the machine trusts it");
    assert!(
        !shakes_hands("other.pem").await,
        "the machine does not trust it"
    );
}
