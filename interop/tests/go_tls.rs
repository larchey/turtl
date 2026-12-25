//! Full TLS 1.3 handshakes between rustls with turtl's hybrid key exchange
//! and Go's crypto/tls, in both roles, for each RFC 10024 group. Each side
//! offers and accepts only the one group, so a handshake completes only if
//! the shares and the shared secret match byte for byte.
//!
//! Needs Go 1.26 or later (`go` on the PATH, or `TURTL_GO`).

use rustls::crypto::{ring, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use turtl_interop::{TurtlGroup, SECP256R1MLKEM768, SECP384R1MLKEM1024, X25519MLKEM768};

fn go() -> Command {
    let go = std::env::var("TURTL_GO").unwrap_or_else(|_| "go".into());
    let mut cmd = Command::new(go);
    cmd.current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("go"));
    cmd
}

/// A fresh directory with a throwaway CA and certificate from the Go side.
fn certificate(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let status = go().args(["run", ".", "cert"]).arg(&dir).status().unwrap();
    assert!(status.success(), "go run . cert failed");
    dir
}

/// rustls's `ring` provider with turtl's group as the only key exchange.
/// (`ring::default_provider` is deprecated only because ring itself has no
/// post-quantum key exchange; that part is replaced here.)
#[allow(deprecated)]
fn provider(group: &'static TurtlGroup) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![group],
        ..ring::default_provider()
    })
}

fn group_name(group: &TurtlGroup) -> &'static str {
    use turtl::hybrid::Group;
    match group.0 {
        Group::X25519MlKem768 => "X25519MLKEM768",
        Group::SecP256r1MlKem768 => "SecP256r1MLKEM768",
        Group::SecP384r1MlKem1024 => "SecP384r1MLKEM1024",
    }
}

/// turtl (in rustls) is the client; Go is the server.
fn turtl_client(group: &'static TurtlGroup) {
    let name = group_name(group);
    let dir = certificate(&format!("client-{name}"));
    let mut server = go()
        .args(["run", ".", "server", name])
        .arg(&dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(server.stdout.take().unwrap());
    let mut port = String::new();
    out.read_line(&mut port).unwrap();
    let port: u16 = port.trim().parse().expect("the Go server's port");

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(dir.join("ca.pem")).unwrap())
        .unwrap();
    let config = ClientConfig::builder_with_provider(provider(group))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
        .unwrap();
    let mut tls = StreamOwned::new(conn, TcpStream::connect(("127.0.0.1", port)).unwrap());
    tls.write_all(b"hello from turtl\n").unwrap();
    let mut echo = String::new();
    BufReader::new(&mut tls).read_line(&mut echo).unwrap();
    assert_eq!(echo, "hello from turtl\n");
    assert_eq!(
        tls.conn.negotiated_key_exchange_group().unwrap().name(),
        group.0.code_point().into()
    );
    drop(tls);

    let mut report = String::new();
    out.read_to_string(&mut report).unwrap();
    assert!(server.wait().unwrap().success(), "Go server failed");
    assert_eq!(report.trim(), format!("ok {name}"));
}

/// Go is the client; turtl (in rustls) is the server.
fn turtl_server(group: &'static TurtlGroup) {
    let name = group_name(group);
    let dir = certificate(&format!("server-{name}"));
    let cert = CertificateDer::from_pem_file(dir.join("cert.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_file(dir.join("key.pem")).unwrap();
    let config = ServerConfig::builder_with_provider(provider(group))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let client = go()
        .args(["run", ".", "client", name, &port.to_string()])
        .arg(&dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (socket, _) = listener.accept().unwrap();
    let mut tls = StreamOwned::new(ServerConnection::new(Arc::new(config)).unwrap(), socket);
    let mut line = String::new();
    BufReader::new(&mut tls).read_line(&mut line).unwrap();
    assert_eq!(line, "hello from go\n");
    tls.write_all(line.as_bytes()).unwrap();
    tls.flush().unwrap();
    assert_eq!(
        tls.conn.negotiated_key_exchange_group().unwrap().name(),
        group.0.code_point().into()
    );

    let output = client.wait_with_output().unwrap();
    assert!(output.status.success(), "Go client failed");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        format!("ok {name}")
    );
}

#[test]
fn x25519mlkem768() {
    turtl_client(&X25519MLKEM768);
    turtl_server(&X25519MLKEM768);
}

#[test]
fn secp256r1mlkem768() {
    turtl_client(&SECP256R1MLKEM768);
    turtl_server(&SECP256R1MLKEM768);
}

#[test]
fn secp384r1mlkem1024() {
    turtl_client(&SECP384R1MLKEM1024);
    turtl_server(&SECP384R1MLKEM1024);
}
