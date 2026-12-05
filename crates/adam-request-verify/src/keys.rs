//! The layout of the keys a store adapter reads and writes, and the two prefixes it puts in front of them.
//!
//! A verifier reads the identity provider's records and the deny lists (`<records>cert:{<kid hex>}`,
//! `<records>deny:...`), and it writes its own claims and counters (`<replay>replay:...`, `<replay>rl:...`,
//! `<replay>ws:...`). The two prefixes are separate settings:
//!
//! * `records` is where the identity provider writes. Every verifier of one deployment reads the same one.
//! * `replay` is where this verifier writes. It defaults to `records`, so a service that shares one replay set with
//!   others (the model gateway does) changes nothing. A workload that must write only its own keys, with its own Redis
//!   user, sets its own: it then needs write access to its own prefix and read access to the records' and the deny
//!   lists'.
//!
//! The braces are Redis hash tags: only the text inside decides the slot, and a claim's keys all carry the person's tag,
//! so a claim is one round trip on a cluster whatever the two prefixes are. This type only builds the names; the adapter
//! that talks to Redis is the consumer's.

use crate::ports::Window;

/// The two prefixes of a verifier's keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPrefixes {
    records: String,
    replay: String,
}

impl KeyPrefixes {
    /// One prefix for the records, the deny lists and the verifier's own keys.
    #[must_use]
    pub fn new(records: &str) -> Self {
        Self {
            records: records.to_owned(),
            replay: records.to_owned(),
        }
    }

    /// The prefix of the verifier's own keys (replay claims, rate counters, WebSocket seats), apart from the records'.
    #[must_use]
    pub fn with_replay(mut self, replay: &str) -> Self {
        replay.clone_into(&mut self.replay);
        self
    }

    /// The prefix of the records and the deny lists.
    #[must_use]
    pub fn records(&self) -> &str {
        &self.records
    }

    /// The prefix of the replay claims, the rate counters and the WebSocket seats.
    #[must_use]
    pub fn replay(&self) -> &str {
        &self.replay
    }

    /// `<records>cert:{<kid hex>}`.
    #[must_use]
    pub fn cert_key(&self, kid: &[u8]) -> String {
        format!("{}cert:{{{}}}", self.records, hex::encode(kid))
    }

    /// `<records>deny:{<sub>}:kid:<kid hex>`: a key's revocation, in the person's slot, with their claims and counters.
    #[must_use]
    pub fn deny_kid_key(&self, sub: &str, kid: &[u8]) -> String {
        format!("{}deny:{{{sub}}}:kid:{}", self.records, hex::encode(kid))
    }

    /// `<records>deny:sub:{<sub>}`.
    #[must_use]
    pub fn deny_sub_key(&self, sub: &str) -> String {
        format!("{}deny:sub:{{{sub}}}", self.records)
    }

    /// `<replay>replay:{<sub>}:<id hex>`: in the person's slot, with their denial.
    #[must_use]
    pub fn replay_key(&self, id: &[u8], sub: &str) -> String {
        format!("{}replay:{{{sub}}}:{}", self.replay, hex::encode(id))
    }

    /// `<replay>rl:key:{<sub>}:<kid hex>:<window>`: in the person's slot, with their claims.
    #[must_use]
    pub fn key_rate_key(&self, sub: &str, kid: &[u8], window: Window) -> String {
        format!(
            "{}rl:key:{{{sub}}}:{}:{}",
            self.replay,
            hex::encode(kid),
            window.index
        )
    }

    /// `<replay>rl:addr:{<bucket>}:<window>`.
    #[must_use]
    pub fn address_rate_key(&self, bucket: &str, window: Window) -> String {
        format!("{}rl:addr:{{{bucket}}}:{}", self.replay, window.index)
    }

    /// `<replay>rl:acct:{<sub>}:<route>:<window>`: one person's requests on one route, in the person's slot.
    #[must_use]
    pub fn account_rate_key(&self, sub: &str, route: &str, window: Window) -> String {
        format!("{}rl:acct:{{{sub}}}:{route}:{}", self.replay, window.index)
    }

    /// `<replay>ws:key:{<sub>}:<kid hex>`: the key's open WebSocket connections, in the person's slot.
    #[must_use]
    pub fn key_connections_key(&self, sub: &str, kid: &[u8]) -> String {
        format!("{}ws:key:{{{sub}}}:{}", self.replay, hex::encode(kid))
    }

    /// `<replay>ws:sub:{<sub>}`: all of the person's open WebSocket connections.
    #[must_use]
    pub fn account_connections_key(&self, sub: &str) -> String {
        format!("{}ws:sub:{{{sub}}}", self.replay)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KID: &[u8] = &[0xab, 0xcd];

    fn window() -> Window {
        Window::at(1_800_000_000, 60)
    }

    #[test]
    fn one_prefix_covers_every_key_by_default() {
        let k = KeyPrefixes::new("edge:");
        assert_eq!(k.replay(), "edge:");
        assert_eq!(k.cert_key(KID), "edge:cert:{abcd}");
        assert_eq!(k.deny_kid_key("p", KID), "edge:deny:{p}:kid:abcd");
        assert_eq!(k.deny_sub_key("p"), "edge:deny:sub:{p}");
        assert_eq!(k.replay_key(KID, "p"), "edge:replay:{p}:abcd");
        assert_eq!(
            k.key_rate_key("p", KID, window()),
            format!("edge:rl:key:{{p}}:abcd:{}", window().index)
        );
        assert_eq!(
            k.address_rate_key("1.2.3.4", window()),
            format!("edge:rl:addr:{{1.2.3.4}}:{}", window().index)
        );
        assert_eq!(
            k.account_rate_key("p", "/r", window()),
            format!("edge:rl:acct:{{p}}:/r:{}", window().index)
        );
        assert_eq!(k.key_connections_key("p", KID), "edge:ws:key:{p}:abcd");
        assert_eq!(k.account_connections_key("p"), "edge:ws:sub:{p}");
    }

    #[test]
    fn a_replay_prefix_moves_only_what_the_verifier_writes() {
        let k = KeyPrefixes::new("edge:").with_replay("agent:");
        assert_eq!(k.records(), "edge:");
        assert_eq!(k.replay(), "agent:");
        // read: the identity provider's and the deny lists'
        assert_eq!(k.cert_key(KID), "edge:cert:{abcd}");
        assert_eq!(k.deny_kid_key("p", KID), "edge:deny:{p}:kid:abcd");
        assert_eq!(k.deny_sub_key("p"), "edge:deny:sub:{p}");
        // written: the verifier's own
        assert_eq!(k.replay_key(KID, "p"), "agent:replay:{p}:abcd");
        assert!(
            k.key_rate_key("p", KID, window())
                .starts_with("agent:rl:key:")
        );
        assert!(
            k.address_rate_key("a", window())
                .starts_with("agent:rl:addr:")
        );
        assert!(
            k.account_rate_key("p", "r", window())
                .starts_with("agent:rl:acct:")
        );
        assert_eq!(k.key_connections_key("p", KID), "agent:ws:key:{p}:abcd");
        assert_eq!(k.account_connections_key("p"), "agent:ws:sub:{p}");
    }

    #[test]
    fn the_person_s_hash_tag_is_the_same_whatever_the_prefixes() {
        let k = KeyPrefixes::new("a:").with_replay("b:");
        let tag = |key: String| key[key.find('{').unwrap()..key.find('}').unwrap()].to_owned();
        let tags = [
            tag(k.deny_kid_key("p", KID)),
            tag(k.deny_sub_key("p")),
            tag(k.replay_key(KID, "p")),
            tag(k.key_rate_key("p", KID, window())),
            tag(k.key_connections_key("p", KID)),
            tag(k.account_connections_key("p")),
        ];
        assert!(tags.iter().all(|t| t == "{p"));
    }
}
