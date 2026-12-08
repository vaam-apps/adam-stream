//! The codec of `application/vnd.another.cose+cbor-seq; v=1`.
//!
//! Pure: no I/O, no async runtime, no HTTP types. Two body forms share the media type. A **stream** is item 0, a
//! [`StreamConfig`] map; item 1, the header (a `COSE_Sign1` that signs the hash of item 0); then signed, chained chunks.
//! A **single message** is one `COSE_Sign1` with the body attached and the config in its protected header. [`Incoming`]
//! tells them apart by the first item. [`HeaderItem`] and [`StreamHeader`] decide on a stream's head alone; [`StreamBody`]
//! takes bytes as they arrive and returns only chunks that verified; [`StreamEncoder`], [`encode_stream`] and
//! [`encode_message`] write what a client sends. An answer is unsigned: [`encode_answer_head`] writes its item 0, the
//! [`AnswerConfig`] that states the server's choice, and [`AnswerDecoder`] reads it back and passes the rest through. The vectors of `vectors/cose-signatures/forms.json` are this crate's
//! tests.

mod answer;
pub mod cbor;
mod config;
mod decode;
mod encode;
mod error;
mod key;
mod media_type;
mod message;

pub use answer::{AnswerConfig, AnswerDecoder, MAX_ANSWER_CONFIG, Pushed, encode_answer_head};
pub use config::{
    Dict, Keys, Kind, L_ACCEPT_DICTS, L_ACCEPT_KEYS, L_ACT_AS, L_CHUNK, L_DICT_ID, L_DICT_VERSION,
    L_KEYS, L_KIND, L_MODE, MAX_ACT_AS, StreamConfig, is_account_id,
};
pub use decode::{
    Alg, Expect, HeaderItem, KID_LEN, LABEL_CHAIN_HASH, LABEL_CONFIG_HASH, MAX_HEADER_B64,
    MEDIA_TYPE, Mode, StreamBody, StreamHeader,
};
pub use encode::{Encoded, Params, StreamEncoder, encode_stream, encode_stream_with};
pub use error::{Class, Error};
pub use key::{Key, sha256, to_be_signed};
pub use media_type::{MediaType, MediaTypeError};
pub use message::{
    EncodedMessage, Form, Incoming, LABEL_MESSAGE_CLAIMS, LABEL_MESSAGE_CONFIG, Message,
    MessageItem, Verified, encode_message, encode_message_with,
};
