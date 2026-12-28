//! The `Accept-Signature` header sent with a 403 when a signature is
//! required, so an agent knows how to sign its next try (RFC 9421 §5.1).

use http::HeaderValue;
use sfv::{DictSerializer, KeyRef, StringRef};

/// Label of the requested signature, the one the agentvetted client uses.
const LABEL: &str = "sig1";
/// The components agentvetted's client signs.
const DEFAULT: [&str; 4] = ["@authority", "@method", "@path", "signature-agent"];

/// What a 403 asks an unsigned agent to sign: the covered components, a
/// `created` and `expires` time, Ed25519, and the `web-bot-auth` tag.
#[derive(Debug, Clone)]
pub struct Challenge {
    header: HeaderValue,
}

/// A component name that can't go in `Accept-Signature`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidComponent(pub String);

impl std::fmt::Display for InvalidComponent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?} is not a component name like @authority or date",
            self.0
        )
    }
}

impl std::error::Error for InvalidComponent {}

impl Default for Challenge {
    /// `@authority`, `@method`, `@path` and `signature-agent`.
    fn default() -> Self {
        Self {
            header: header(&DEFAULT),
        }
    }
}

impl Challenge {
    /// Ask for these components, in order: derived ones such as
    /// `@authority`, or lowercase header names. `signature-agent` is asked
    /// for by its `sig1` member, as Web Bot Auth agents send it.
    ///
    /// # Errors
    ///
    /// [`InvalidComponent`] for an empty list or a name that is neither.
    pub fn new<'a>(
        components: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, InvalidComponent> {
        let names: Vec<&str> = components.into_iter().collect();
        if names.is_empty() {
            return Err(InvalidComponent(String::new()));
        }
        if let Some(bad) = names.iter().find(|n| !component(n)) {
            return Err(InvalidComponent((*bad).to_owned()));
        }
        Ok(Self {
            header: header(&names),
        })
    }

    /// The `Accept-Signature` value.
    #[must_use]
    pub fn header(&self) -> &HeaderValue {
        &self.header
    }
}

/// A lowercase name of letters, digits and `-`, after an optional `@`.
fn component(name: &str) -> bool {
    let field = |s: &str| {
        let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        !s.is_empty() && s.len() <= 64 && s.chars().all(ok)
    };
    field(name.strip_prefix('@').unwrap_or(name))
}

/// `sig1=("@authority" ...);created;expires;alg="ed25519";tag="web-bot-auth"`.
/// Names are checked first, so every value here is a valid sf-string.
fn header(names: &[&str]) -> HeaderValue {
    let mut out = DictSerializer::new();
    let mut list = out.inner_list(key(LABEL));
    for name in names {
        let item = list.bare_item(text(name));
        if *name == "signature-agent" {
            item.parameter(key("key"), text(LABEL));
        }
    }
    list.finish()
        .parameter(key("created"), true)
        .parameter(key("expires"), true)
        .parameter(key("alg"), text("ed25519"))
        .parameter(key("tag"), text("web-bot-auth"));
    let value = out.finish().unwrap_or_default();
    HeaderValue::from_str(&value).unwrap_or(HeaderValue::from_static(""))
}

fn key(name: &str) -> &KeyRef {
    KeyRef::constant(name)
}

fn text(value: &str) -> &StringRef {
    StringRef::constant(value)
}
