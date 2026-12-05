//! Where a leaf comes from: the `LeafSource` port and its two adapters, `issuer` (leaf/v1) and `files`.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::Value;
use zeroize::Zeroizing;

use crate::cert::pem_blocks;
use crate::csr::certificate_request;
use crate::error::LeafError;
use crate::key::SigningKey;
use crate::leaf::Leaf;

/// A boxed future of a leaf.
pub type LeafFuture<'a> = Pin<Box<dyn Future<Output = Result<Leaf, LeafError>> + Send + 'a>>;

/// Gives the workload a leaf: a key and a chain for it. Each call may make a new key; the holder drops the old one once
/// the new leaf is in use.
pub trait LeafSource: Send + Sync {
    /// A new leaf.
    fn leaf(&self) -> LeafFuture<'_>;
}

/// The path of `issueLeaf` on a CrateStack `transport rpc` listener.
pub const ISSUE_LEAF_PATH: &str = "/rpc/procedure.issueLeaf";
/// Where Kubernetes projects a token by default when the pod spec names this path.
pub const DEFAULT_TOKEN_PATH: &str = "/var/run/secrets/another/issuer/token";

/// The `issuer` adapter: a CSR and the pod's projected service-account token to the deployment's issuer, by leaf/v1
/// (`schema/leaf.cstack` of this repository). Plain CrateStack CBOR on the issuer's in-cluster listener: this is the one
/// call made before a leaf exists.
#[derive(Debug, Clone)]
pub struct Issuer {
    base: String,
    audience: String,
    token_path: PathBuf,
    http: reqwest::Client,
}

impl Issuer {
    /// An issuer at `base` (for example `http://another-idp.another-authz.svc:8091`) whose name is `audience`, with the
    /// token read from `token_path` at every call (the kubelet rotates it).
    ///
    /// # Errors
    /// [`LeafError::Unavailable`] when the HTTP client cannot be built.
    pub fn new(
        base: impl Into<String>,
        audience: impl Into<String>,
        token_path: impl Into<PathBuf>,
    ) -> Result<Self, LeafError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| LeafError::Unavailable(e.to_string()))?;
        Ok(Self {
            base: base.into().trim_end_matches('/').to_owned(),
            audience: audience.into(),
            token_path: token_path.into(),
            http,
        })
    }

    async fn issue(&self) -> Result<Leaf, LeafError> {
        let key = SigningKey::generate()?;
        let csr = certificate_request(&key)?;
        let token = Zeroizing::new(tokio::fs::read_to_string(&self.token_path).await.map_err(
            |source| LeafError::Read {
                what: "the token",
                source,
            },
        )?);
        let input = Value::Map(vec![(
            Value::Text("args".into()),
            Value::Map(vec![
                (
                    Value::Text("csr".into()),
                    Value::Text(URL_SAFE_NO_PAD.encode(&csr)),
                ),
                (
                    Value::Text("audience".into()),
                    Value::Text(self.audience.clone()),
                ),
            ]),
        )]);
        let mut body = Vec::new();
        ciborium::into_writer(&input, &mut body).map_err(|_| LeafError::Key("cbor"))?;
        let bearer = Zeroizing::new(format!("Bearer {}", token.trim()));
        let response = self
            .http
            .post(format!("{}{ISSUE_LEAF_PATH}", self.base))
            .header("content-type", "application/cbor")
            .header("accept", "application/cbor")
            .header("authorization", bearer.as_str())
            .body(body)
            .send()
            .await
            .map_err(|e| LeafError::Unavailable(e.without_url().to_string()))?;
        let status = response.status().as_u16();
        let bytes = response
            .bytes()
            .await
            .map_err(|e| LeafError::Unavailable(e.without_url().to_string()))?;
        let answer: Value = ciborium::from_reader(&bytes[..]).unwrap_or(Value::Null);
        match status {
            200 | 201 => {}
            403 | 401 => return Err(LeafError::NotAllowed),
            429 => return Err(LeafError::Cap),
            400..=499 => return Err(LeafError::BadRequest(code(&answer))),
            _ => return Err(LeafError::Unavailable(format!("status {status}"))),
        }
        let leaf = Leaf::new(key, chain(&answer)?)?;
        if field(&answer, "kid").and_then(Value::as_text) != Some(&hex::encode(leaf.kid())) {
            return Err(LeafError::BadAnswer("the kid is not the leaf's"));
        }
        Ok(leaf)
    }
}

impl LeafSource for Issuer {
    fn leaf(&self) -> LeafFuture<'_> {
        Box::pin(self.issue())
    }
}

fn field<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    v.as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some(name))
        .map(|(_, v)| v)
}

/// The refusal code in a CrateStack error body, or `refused`.
fn code(v: &Value) -> String {
    fn find(v: &Value, depth: u8) -> Option<String> {
        if depth > 4 {
            return None;
        }
        match v {
            Value::Text(t)
                if ["bad_csr", "bad_key", "not_allowed", "cap"].contains(&t.as_str()) =>
            {
                Some(t.clone())
            }
            Value::Map(m) => m.iter().find_map(|(_, v)| find(v, depth + 1)),
            Value::Array(a) => a.iter().find_map(|v| find(v, depth + 1)),
            _ => None,
        }
    }
    find(v, 0).unwrap_or_else(|| "refused".to_owned())
}

fn chain(answer: &Value) -> Result<Vec<Vec<u8>>, LeafError> {
    let items = field(answer, "chain")
        .and_then(Value::as_array)
        .ok_or(LeafError::BadAnswer("no chain"))?;
    items
        .iter()
        .map(|c| {
            c.as_text()
                .and_then(|t| URL_SAFE_NO_PAD.decode(t).ok())
                .ok_or(LeafError::BadAnswer("a chain entry is not base64url DER"))
        })
        .collect()
}

/// The `files` adapter: a chain (PEM, leaf first) and its PKCS#8 key (PEM) from files, for tests and for operators with
/// their own tooling. It reads them at every call, so a renewal picks up files an operator replaced.
#[derive(Debug, Clone)]
pub struct Files {
    chain: PathBuf,
    key: PathBuf,
}

impl Files {
    /// The two files.
    pub fn new(chain: impl Into<PathBuf>, key: impl Into<PathBuf>) -> Self {
        Self {
            chain: chain.into(),
            key: key.into(),
        }
    }

    async fn read(&self) -> Result<Leaf, LeafError> {
        let chain_pem = tokio::fs::read_to_string(&self.chain)
            .await
            .map_err(|source| LeafError::Read {
                what: "the chain",
                source,
            })?;
        let key_pem = Zeroizing::new(tokio::fs::read_to_string(&self.key).await.map_err(
            |source| LeafError::Read {
                what: "the key",
                source,
            },
        )?);
        let mut keys = pem_blocks(&key_pem, "PRIVATE KEY")?;
        let der = Zeroizing::new(keys.pop().ok_or(LeafError::Parse("a PKCS#8 PEM key"))?);
        for mut k in keys {
            zeroize::Zeroize::zeroize(&mut k);
        }
        let key = SigningKey::from_pkcs8(&der)?;
        Leaf::new(key, pem_blocks(&chain_pem, "CERTIFICATE")?)
    }
}

impl LeafSource for Files {
    fn leaf(&self) -> LeafFuture<'_> {
        Box::pin(self.read())
    }
}
