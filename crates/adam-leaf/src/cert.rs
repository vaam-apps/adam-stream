//! Just enough of X.509 (RFC 5280) to read a leaf's validity and check that it certifies our key, and of PEM to read the
//! `files` adapter's inputs. The issuer is trusted to issue; these checks catch an answer for another key or a garbled
//! one, before the workload signs with it.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use jiff::Timestamp;

use crate::error::LeafError;

/// One DER element: its tag, its content, and the rest after it.
fn next(der: &[u8]) -> Result<(u8, &[u8], &[u8]), LeafError> {
    let bad = || LeafError::Parse("a certificate (DER)");
    let (&tag, rest) = der.split_first().ok_or_else(bad)?;
    let (&first, rest) = rest.split_first().ok_or_else(bad)?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return Err(bad());
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return Err(bad());
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

/// A UTCTime (`YYMMDDHHMMSSZ`) or a GeneralizedTime (`YYYYMMDDHHMMSSZ`).
fn time(tag: u8, v: &[u8]) -> Result<Timestamp, LeafError> {
    let bad = || LeafError::Parse("a certificate's validity");
    let s = std::str::from_utf8(v).map_err(|_| bad())?;
    let full = match (tag, s.len()) {
        (0x17, 13) => {
            let yy: u32 = s[..2].parse().map_err(|_| bad())?;
            format!("{}{s}", if yy >= 50 { "19" } else { "20" })
        }
        (0x18, 15) => s.to_owned(),
        _ => return Err(bad()),
    };
    let iso = format!(
        "{}-{}-{}T{}:{}:{}Z",
        &full[0..4],
        &full[4..6],
        &full[6..8],
        &full[8..10],
        &full[10..12],
        &full[12..14]
    );
    iso.parse().map_err(|_| bad())
}

/// The `notBefore` and `notAfter` of a certificate.
///
/// # Errors
/// [`LeafError::Parse`] when the bytes are not a certificate.
pub fn validity(cert: &[u8]) -> Result<(Timestamp, Timestamp), LeafError> {
    let (_, certificate, _) = next(cert)?;
    let (_, tbs, _) = next(certificate)?;
    let mut rest = tbs;
    let (tag, _, r) = next(rest)?;
    rest = if tag == 0xa0 { r } else { tbs }; // the explicit version, when present
    let (_, _, rest) = next(rest)?; // serialNumber
    let (_, _, rest) = next(rest)?; // signature
    let (_, _, rest) = next(rest)?; // issuer
    let (_, validity, _) = next(rest)?;
    let (t1, v1, r) = next(validity)?;
    let (t2, v2, _) = next(r)?;
    Ok((time(t1, v1)?, time(t2, v2)?))
}

/// True when `cert` holds `spki` as a whole element of its DER. Every element is walked, so a match is a real
/// `SubjectPublicKeyInfo` element, not a run of bytes inside another value.
#[must_use]
pub fn certifies(cert: &[u8], spki: &[u8]) -> bool {
    fn walk(der: &[u8], spki: &[u8], depth: u8) -> bool {
        let mut rest = der;
        while !rest.is_empty() {
            let Ok((tag, content, r)) = next(rest) else {
                return false;
            };
            let whole = &rest[..rest.len() - r.len()];
            if whole == spki {
                return true;
            }
            // Constructed elements (SEQUENCE, SET, context tags) are walked into.
            if tag & 0x20 != 0 && depth < 8 && walk(content, spki, depth + 1) {
                return true;
            }
            rest = r;
        }
        false
    }
    walk(cert, spki, 0)
}

/// Every PEM block labelled `label`, decoded.
///
/// # Errors
/// [`LeafError::Parse`] when a block is not base64.
pub fn pem_blocks(text: &str, label: &str) -> Result<Vec<Vec<u8>>, LeafError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&begin) {
        let after = &rest[start + begin.len()..];
        let stop = after.find(&end).ok_or(LeafError::Parse("PEM"))?;
        let body: String = after[..stop]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        out.push(STANDARD.decode(body).map_err(|_| LeafError::Parse("PEM"))?);
        rest = &after[stop + end.len()..];
    }
    Ok(out)
}
