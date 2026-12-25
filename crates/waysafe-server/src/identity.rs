//! Who has used a trial, without storing who they are. **The same secret and input must
//! always give the same values**: existing links, cookies and trials depend on it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use waysafe_core::finding::hex;
use waysafe_core::manifest::sha256;
use waysafe_core::util::text::trim_space;

pub struct Signer(Vec<u8>);

impl Signer {
    pub fn new(secret: &str) -> Self {
        Self(secret.as_bytes().to_vec())
    }

    fn sign(&self, text: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0).expect("any length is a valid key");
        mac.update(text.as_bytes());
        hex(&mac.finalize().into_bytes())
    }

    pub fn hash(&self, kind: &str, value: &str) -> String {
        self.sign(&format!("{kind}:{value}"))[..32].to_owned()
    }

    pub fn email_hash(&self, email: &str) -> String {
        self.hash("email", &normal_email(email))
    }

    /// The value of the trial cookie.
    pub fn trial_cookie(&self, token_id: &str) -> String {
        format!("{token_id}.{}", &self.sign(&format!("trial:{token_id}"))[..24])
    }

    /// The token in a trial cookie, if we have signed it.
    pub fn read_trial_cookie<'c>(&self, cookie: &'c str) -> Option<&'c str> {
        let (token_id, _) = cookie.split_once('.').filter(|(id, _)| !id.is_empty())?;
        is_same(&self.trial_cookie(token_id), cookie).then_some(token_id)
    }
}

/// Takes the same time wherever the difference is.
pub fn is_same(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub fn token_hash(token: &str) -> String {
    sha256(token.as_bytes())
}

/// 24 random bytes that open one report.
pub fn new_token() -> String {
    let mut bytes = [0; 24];
    getrandom::fill(&mut bytes).expect("the system has random numbers");
    hex(&bytes)
}

/// One address for all the ways to write it: no `+tag`, and no dots for Gmail.
pub fn normal_email(email: &str) -> String {
    let email = trim_space(email).to_lowercase();
    let mut parts = email.split('@');
    let (local, domain) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
    let local = local.split('+').next().unwrap_or_default();
    if matches!(domain, "gmail.com" | "googlemail.com") {
        format!("{}@{domain}", local.replace('.', ""))
    } else {
        format!("{local}@{domain}")
    }
}

/// The address of the visitor. Every trusted proxy adds one at the right; what is further
/// left was sent by the visitor and can be a lie.
pub fn client_address(forwarded: Option<&str>, trusted_proxies: usize, peer: IpAddr) -> String {
    let parts: Vec<&str> =
        forwarded.unwrap_or_default().split(',').map(trim_space).filter(|part| !part.is_empty()).collect();
    match parts.get(parts.len().saturating_sub(trusted_proxies)) {
        Some(address) if trusted_proxies > 0 => (*address).to_owned(),
        _ => peer.to_string(),
    }
}

/// One group for all addresses that one visitor can easily have: for IPv6 the /64 network.
pub fn address_group(address: &str) -> String {
    let address = trim_space(address).to_lowercase();
    let v4 = address.strip_prefix("::ffff:").unwrap_or(&address);
    if v4.parse::<Ipv4Addr>().is_ok() {
        return v4.to_owned();
    }
    let without_zone = match address.split_once('%') {
        Some((_, "")) => &address,
        Some((address, _)) => address,
        None => &address,
    };
    match without_zone.parse::<Ipv6Addr>() {
        Ok(v6) => {
            let [a, b, c, d, ..] = v6.segments();
            format!("{a:04x}:{b:04x}:{c:04x}:{d:04x}::/64")
        }
        Err(_) if address.is_empty() => "unknown".to_owned(),
        Err(_) => address,
    }
}
