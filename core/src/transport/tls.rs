use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, RwLock};

use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, OtherError,
    PeerIncompatible, ServerConfig, SignatureAlgorithm, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

use super::TransportError;

pub(crate) const ALPN_QUIC: &[u8] = b"arborsync-quic-v2";
pub(crate) const ALPN_TCP: &[u8] = b"arborsync-tcp-v2";
pub(crate) const TLS_SERVER_NAME: &str = "arborsync.internal";

const ED25519_OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
const ED25519_ALG_ID: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
const ED25519_SPKI_PREFIX: &[u8; 12] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
/// DER Name `CN=arborsync`.
const ARBORSYNC_NAME_DER: &[u8] = &[
    0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, b'a', b'r',
    b'b', b'o', b'r', b's', b'y', b'n', b'c',
];
/// DER Validity: UTCTime `200101000000Z` .. GeneralizedTime `99991231235959Z` (RFC 5280 §4.1.2.5).
const VALIDITY_DER: &[u8] = &[
    0x30, 0x20, 0x17, 0x0d, b'2', b'0', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
    b'0', b'Z', 0x18, 0x0f, b'9', b'9', b'9', b'9', b'1', b'2', b'3', b'1', b'2', b'3', b'5',
    b'9', b'5', b'9', b'Z',
];

/// Dynamic set of authorized slave Ed25519 public keys checked during the TLS 1.3 handshake.
#[derive(Clone, Default)]
pub struct PeerAllowlist {
    keys: Arc<RwLock<HashSet<[u8; 32]>>>,
}

impl PeerAllowlist {
    pub fn new(keys: impl IntoIterator<Item = [u8; 32]>) -> Self {
        Self { keys: Arc::new(RwLock::new(keys.into_iter().collect())) }
    }

    pub fn replace(&self, keys: impl IntoIterator<Item = [u8; 32]>) {
        let mut guard = self.keys.write().expect("peer allowlist lock");
        guard.clear();
        guard.extend(keys);
    }

    pub fn contains(&self, key: &[u8; 32]) -> bool {
        self.keys.read().expect("peer allowlist lock").contains(key)
    }
}

impl fmt::Debug for PeerAllowlist {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.keys.read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("PeerAllowlist").field("count", &count).finish()
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unknown static key")]
pub(crate) struct UnauthorizedPeerError;

#[derive(Debug, thiserror::Error)]
#[error("master pin miss")]
struct UnpinnedServerError;

pub(crate) fn is_unauthorized_rustls_err(err: &rustls::Error) -> bool {
    matches!(
        err,
        rustls::Error::InvalidCertificate(CertificateError::Other(other))
            if other.0.downcast_ref::<UnauthorizedPeerError>().is_some()
    )
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag);
    match body.len() {
        0..=127 => out.push(body.len() as u8),
        128..=255 => out.extend_from_slice(&[0x81, body.len() as u8]),
        n => {
            let len = u16::try_from(n).expect("DER length fits in u16");
            out.push(0x82);
            out.extend_from_slice(&len.to_be_bytes());
        }
    }
    out.extend_from_slice(body);
    out
}

/// Deterministically builds a self-signed X.509v3 Ed25519 certificate for `keypair`.
pub(crate) fn self_signed_ed25519_cert(keypair: &Ed25519KeyPair) -> CertificateDer<'static> {
    let pubkey = keypair.public_key().as_ref();
    let mut serial = [0u8; 16];
    serial.copy_from_slice(&pubkey[..16]);
    serial[0] = (serial[0] & 0x7f) | 0x01; // positive, non-zero canonical DER INTEGER

    let mut tbs_body = Vec::with_capacity(160);
    for part in [
        &[0xa0, 0x03, 0x02, 0x01, 0x02][..], // version v3
        &der_tlv(0x02, &serial),             // serialNumber
        ED25519_ALG_ID,                      // signature
        ARBORSYNC_NAME_DER,                  // issuer
        VALIDITY_DER,                        // validity
        ARBORSYNC_NAME_DER,                  // subject
        ED25519_SPKI_PREFIX,                 // subjectPublicKeyInfo prefix
        pubkey,                              // 32-byte Ed25519 public key
    ] {
        tbs_body.extend_from_slice(part);
    }
    let tbs = der_tlv(0x30, &tbs_body);
    let sig = keypair.sign(&tbs);
    let mut sig_val = Vec::with_capacity(1 + sig.as_ref().len());
    sig_val.push(0x00);
    sig_val.extend_from_slice(sig.as_ref());
    let sig_bits = der_tlv(0x03, &sig_val);

    let mut cert_body = Vec::with_capacity(tbs.len() + ED25519_ALG_ID.len() + sig_bits.len());
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(ED25519_ALG_ID);
    cert_body.extend_from_slice(&sig_bits);
    CertificateDer::from(der_tlv(0x30, &cert_body))
}

fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&lb, rest) = rest.split_first()?;
    let (len, rest) = if lb & 0x80 == 0 {
        (lb as usize, rest)
    } else {
        let n = (lb & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n || rest[0] == 0 {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |acc, &b| (acc << 8) | b as usize);
        if len < 128 {
            return None;
        }
        (len, &rest[n..])
    };
    let (val, tail) = rest.split_at_checked(len)?;
    Some((tag, val, tail))
}

fn expect_tlv(input: &[u8], want: u8) -> Option<(&[u8], &[u8])> {
    let (tag, val, rest) = read_tlv(input)?;
    (tag == want).then_some((val, rest))
}

fn extract_ed25519_spki(cert_der: &[u8]) -> Option<[u8; 32]> {
    let (cert_body, tail) = expect_tlv(cert_der, 0x30)?;
    if !tail.is_empty() {
        return None;
    }
    let (tbs, rest) = expect_tlv(cert_body, 0x30)?;
    let (_, rest) = expect_tlv(rest, 0x30)?; // signatureAlgorithm
    let (_, tail) = expect_tlv(rest, 0x03)?; // signatureValue
    if !tail.is_empty() {
        return None;
    }

    let mut rest = match read_tlv(tbs) {
        Some((0xa0, _, rest)) => rest, // optional [0] version
        _ => tbs,
    };
    for want in [0x02u8, 0x30, 0x30, 0x30, 0x30] {
        // serialNumber, signature, issuer, validity, subject
        (_, rest) = expect_tlv(rest, want)?;
    }
    let (spki, _) = expect_tlv(rest, 0x30)?;
    let (alg, rest) = expect_tlv(spki, 0x30)?;
    if alg != ED25519_OID {
        return None;
    }
    let (bits, tail) = expect_tlv(rest, 0x03)?;
    if !tail.is_empty() || bits.len() != 33 || bits[0] != 0x00 {
        return None;
    }
    bits[1..33].try_into().ok()
}

/// Extracts the verified 32-byte Ed25519 public key from a peer's leaf certificate SPKI.
pub fn extract_peer_pubkey(certs: &[CertificateDer<'_>]) -> Option<[u8; 32]> {
    (certs.len() == 1).then(|| extract_ed25519_spki(certs[0].as_ref()))?
}

#[derive(Debug)]
struct Ed25519Key(Arc<Ed25519KeyPair>);

impl SigningKey for Ed25519Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(Ed25519Key(Arc::clone(&self.0))) as Box<dyn Signer>)
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

impl Signer for Ed25519Key {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Ok(self.0.sign(message).as_ref().to_vec())
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

fn cert_resolver(secret: &[u8; 32]) -> Result<Arc<SingleCertAndKey>, TransportError> {
    let kp = Arc::new(
        Ed25519KeyPair::from_seed_unchecked(secret)
            .map_err(|err| TransportError::Tls(format!("invalid Ed25519 seed: {err}")))?,
    );
    let cert = self_signed_ed25519_cert(&kp);
    Ok(Arc::new(SingleCertAndKey::from(CertifiedKey::new(
        vec![cert],
        Arc::new(Ed25519Key(kp)),
    ))))
}

fn leaf_pubkey(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> Result<[u8; 32], rustls::Error> {
    if !intermediates.is_empty() {
        return Err(rustls::Error::InvalidCertificate(CertificateError::BadEncoding));
    }
    extract_ed25519_spki(end_entity.as_ref())
        .ok_or(rustls::Error::InvalidCertificate(CertificateError::BadEncoding))
}

fn verify_ed25519_tls13_sig(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    if dss.scheme != SignatureScheme::ED25519 {
        return Err(rustls::Error::InvalidCertificate(CertificateError::BadSignature));
    }
    let pubkey = extract_ed25519_spki(cert.as_ref())
        .ok_or(rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
    UnparsedPublicKey::new(&ED25519, &pubkey)
        .verify(message, dss.signature())
        .map(|()| HandshakeSignatureValid::assertion())
        .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadSignature))
}

#[derive(Debug)]
struct PinnedServerVerifier(Arc<[[u8; 32]]>);

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let key = leaf_pubkey(end_entity, intermediates)?;
        if self.0.contains(&key) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(UnpinnedServerError)),
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_ed25519_tls13_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[derive(Debug)]
struct AllowlistClientVerifier(PeerAllowlist);

impl ClientCertVerifier for AllowlistClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let key = leaf_pubkey(end_entity, intermediates)?;
        if self.0.contains(&key) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(UnauthorizedPeerError)),
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_ed25519_tls13_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[allow(deprecated)] // ring CryptoProvider is intentionally selected per Cargo features.
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub(crate) fn server_config(
    secret: &[u8; 32],
    allowlist: PeerAllowlist,
    alpn: &[u8],
) -> Result<ServerConfig, TransportError> {
    let mut cfg = ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| TransportError::Tls(err.to_string()))?
        .with_client_cert_verifier(Arc::new(AllowlistClientVerifier(allowlist)))
        .with_cert_resolver(cert_resolver(secret)?);
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(cfg)
}

pub(crate) fn client_config(
    secret: &[u8; 32],
    pinned_masters: &[[u8; 32]],
    alpn: &[u8],
) -> Result<ClientConfig, TransportError> {
    if pinned_masters.is_empty() {
        return Err(TransportError::Tls("no pinned master public keys".into()));
    }
    let mut cfg = ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| TransportError::Tls(err.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServerVerifier(Arc::from(pinned_masters))))
        .with_client_cert_resolver(cert_resolver(secret)?);
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::public_from_secret;

    #[test]
    fn self_signed_cert_is_deterministic_and_extracts_exact_pubkey() {
        let secret = [0x42u8; 32];
        let expected = public_from_secret(&secret);
        let kp = Ed25519KeyPair::from_seed_unchecked(&secret).unwrap();

        let cert1 = self_signed_ed25519_cert(&kp);
        let cert2 = self_signed_ed25519_cert(&kp);
        assert_eq!(cert1.as_ref(), cert2.as_ref());
        assert_eq!(
            extract_peer_pubkey(std::slice::from_ref(&cert1)),
            Some(expected)
        );

        let (cert_body, tail) = expect_tlv(cert1.as_ref(), 0x30).unwrap();
        assert!(tail.is_empty());
        let (_, rest) = expect_tlv(cert_body, 0x30).unwrap();
        let tbs_raw = &cert_body[..cert_body.len() - rest.len()];
        let (alg, rest) = expect_tlv(rest, 0x30).unwrap();
        assert_eq!(alg, ED25519_OID);
        let (sig_bits, tail) = expect_tlv(rest, 0x03).unwrap();
        assert!(tail.is_empty() && sig_bits.len() == 65 && sig_bits[0] == 0x00);
        UnparsedPublicKey::new(&ED25519, &expected)
            .verify(tbs_raw, &sig_bits[1..])
            .expect("self-signed X.509 signature must verify");
    }

    #[test]
    fn extract_peer_pubkey_rejects_malformed_or_multi_cert_chains() {
        let kp = Ed25519KeyPair::from_seed_unchecked(&[0x11u8; 32]).unwrap();
        let cert = self_signed_ed25519_cert(&kp);
        assert_eq!(extract_peer_pubkey(&[]), None);
        assert_eq!(extract_peer_pubkey(&[cert.clone(), cert.clone()]), None);

        let mut with_trailing = cert.as_ref().to_vec();
        with_trailing.push(0x00);
        assert_eq!(extract_peer_pubkey(&[CertificateDer::from(with_trailing)]), None);

        let truncated = CertificateDer::from(cert.as_ref()[..cert.as_ref().len() - 5].to_vec());
        assert_eq!(extract_peer_pubkey(&[truncated]), None);
    }

    #[derive(Debug)]
    struct HandshakeResult {
        alpn: Option<Vec<u8>>,
        client_key: [u8; 32],
        server_key: [u8; 32],
    }

    fn run_in_memory_handshake(
        client_cfg: Arc<ClientConfig>,
        server_cfg: Arc<ServerConfig>,
    ) -> Result<HandshakeResult, rustls::Error> {
        let sni = ServerName::try_from(TLS_SERVER_NAME).unwrap().to_owned();
        let mut client = rustls::ClientConnection::new(client_cfg, sni)?;
        let mut server = rustls::ServerConnection::new(server_cfg)?;
        let mut c2s = Vec::new();
        let mut s2c = Vec::new();
        while client.is_handshaking() || server.is_handshaking() {
            c2s.clear();
            client.write_tls(&mut c2s).unwrap();
            if !c2s.is_empty() {
                server.read_tls(&mut c2s.as_slice()).unwrap();
                server.process_new_packets()?;
            }
            s2c.clear();
            server.write_tls(&mut s2c).unwrap();
            if !s2c.is_empty() {
                client.read_tls(&mut s2c.as_slice()).unwrap();
                client.process_new_packets()?;
            }
        }
        Ok(HandshakeResult {
            alpn: server.alpn_protocol().map(|p| p.to_vec()),
            client_key: extract_peer_pubkey(server.peer_certificates().unwrap()).unwrap(),
            server_key: extract_peer_pubkey(client.peer_certificates().unwrap()).unwrap(),
        })
    }

    #[test]
    fn tls13_enforces_alpn_domain_separation_and_mutual_ed25519_auth() {
        let m_sec = [0x11u8; 32];
        let s_sec = [0x22u8; 32];
        let r_sec = [0x33u8; 32];
        let m_pub = public_from_secret(&m_sec);
        let s_pub = public_from_secret(&s_sec);
        let r_pub = public_from_secret(&r_sec);

        let srv = Arc::new(server_config(&m_sec, PeerAllowlist::new([s_pub]), ALPN_TCP).unwrap());
        let ok_cli = Arc::new(client_config(&s_sec, &[m_pub], ALPN_TCP).unwrap());
        let res = run_in_memory_handshake(ok_cli, Arc::clone(&srv)).unwrap();
        assert_eq!(res.alpn.as_deref(), Some(ALPN_TCP));
        assert_eq!(res.client_key, s_pub);
        assert_eq!(res.server_key, m_pub);

        // Cross-protocol ALPN mismatch (QUIC client against TCP server) must fail.
        let wrong_alpn = Arc::new(client_config(&s_sec, &[m_pub], ALPN_QUIC).unwrap());
        assert!(run_in_memory_handshake(wrong_alpn, Arc::clone(&srv)).is_err());

        // Wrong master pin must fail.
        let wrong_pin = Arc::new(client_config(&s_sec, &[r_pub], ALPN_TCP).unwrap());
        assert!(run_in_memory_handshake(wrong_pin, Arc::clone(&srv)).is_err());

        // Unauthorized client key must fail with UnauthorizedPeerError.
        let rogue_cli = Arc::new(client_config(&r_sec, &[m_pub], ALPN_TCP).unwrap());
        let err = run_in_memory_handshake(rogue_cli, srv).unwrap_err();
        assert!(is_unauthorized_rustls_err(&err), "unexpected error: {err:?}");
    }
}
