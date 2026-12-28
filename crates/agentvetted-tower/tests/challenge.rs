//! Route rules in the layer, and the `Accept-Signature` header on a 403
//! sent because a signature is required.
#![allow(clippy::unwrap_used)]

use agentvetted_client::{Signer, sign};
use agentvetted_sig::request::RequestKeys;
use agentvetted_tower::{AgentVettedLayer, Challenge, ClaimChecker, Policy, RequestVerifier};
use http::{Method, Request, Response, StatusCode, header::USER_AGENT};
use std::convert::Infallible;
use std::net::IpAddr;
use time::OffsetDateTime;
use tower::{Layer, ServiceExt, service_fn};

#[derive(Clone, Copy)]
struct Peer(IpAddr);

const GOOGLE: &str = r#"{"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]}"#;
const GOOGLEBOT: &str = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";

/// Open reads of rooms; everything else needs a signature.
const HOTEL: &str = "default = \"allow\"\n[require]\nsigned_request = true\n\
    [[route]]\npath = \"/rooms\"\nmethods = [\"GET\"]\n[route.require]\nsigned_request = false";

fn signer() -> Signer {
    Signer::new([3; 32], "https://agent.example/keys".parse().unwrap()).unwrap()
}

fn layer() -> AgentVettedLayer {
    let mut keys = RequestKeys::default();
    keys.add_key_set(signer().key_directory().as_bytes())
        .unwrap();
    let verifier = RequestVerifier::new()
        .with_keys(keys)
        .expect_authority("shop.example");
    let checker = ClaimChecker::new()
        .without_list_fetch()
        .without_reverse_dns()
        .with_list("googlebot", GOOGLE.as_bytes(), OffsetDateTime::now_utc())
        .unwrap();
    AgentVettedLayer::new(verifier, Policy::parse(HOTEL).unwrap())
        .with_claims(checker, |ext, _| ext.get::<Peer>().map(|p| p.0))
}

fn request(method: Method, path: &str) -> Request<String> {
    let uri = format!("https://shop.example{path}");
    Request::builder()
        .method(method)
        .uri(uri)
        .body(String::new())
        .unwrap()
}

async fn send(layer: AgentVettedLayer, req: Request<String>) -> Response<String> {
    let ok = service_fn(|_: Request<String>| async { Ok::<_, Infallible>(Response::default()) });
    layer.layer(ok).oneshot(req).await.unwrap()
}

fn accept_signature(res: &Response<String>) -> Option<String> {
    let value = res.headers().get("accept-signature")?;
    Some(value.to_str().unwrap().to_owned())
}

#[tokio::test]
async fn unsigned_write_gets_403_and_what_to_sign() {
    let res = send(layer(), request(Method::POST, "/bookings")).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let header = accept_signature(&res).unwrap();
    assert_eq!(
        header,
        r#"sig1=("@authority" "@method" "@path" "signature-agent";key="sig1");created;expires;alg="ed25519";tag="web-bot-auth""#
    );
    let dict = sfv::Parser::new(&header).parse_dictionary::<sfv::Dictionary>();
    assert!(dict.unwrap().contains_key("sig1"));
}

#[tokio::test]
async fn unsigned_read_of_an_open_route_passes() {
    let res = send(layer(), request(Method::GET, "/rooms/12")).await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn signed_write_passes() {
    let mut req = request(Method::POST, "/bookings");
    sign(&mut req, &signer()).unwrap();
    let res = send(layer(), req).await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn spoofed_claim_gets_a_bare_403() {
    let mut req = request(Method::GET, "/rooms");
    req.headers_mut()
        .insert(USER_AGENT, GOOGLEBOT.parse().unwrap());
    req.extensions_mut()
        .insert(Peer("203.0.113.7".parse().unwrap()));
    let res = send(layer(), req).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(accept_signature(&res), None);
}

#[tokio::test]
async fn a_path_read_two_ways_gets_a_bare_403() {
    let res = send(layer(), request(Method::GET, "/rooms/../admin")).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(accept_signature(&res), None);
}

#[tokio::test]
async fn servers_can_ask_for_other_components() {
    let challenge = Challenge::new(["@authority", "content-digest"]).unwrap();
    let layer = layer().with_challenge(challenge);
    let res = send(layer, request(Method::POST, "/bookings")).await;
    let header = accept_signature(&res).unwrap();
    assert!(
        header.starts_with(r#"sig1=("@authority" "content-digest");"#),
        "{header}"
    );
}

#[test]
fn bad_component_names_are_refused() {
    for bad in [vec![], vec!["Date"], vec!["@"], vec!["a b"], vec!["\"x\""]] {
        assert!(Challenge::new(bad.clone()).is_err(), "{bad:?}");
    }
}
