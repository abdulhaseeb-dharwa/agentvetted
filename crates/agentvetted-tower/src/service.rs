//! The layer and the service it wraps around a handler.

use crate::challenge::Challenge;
use crate::gate::{Gate, PeerAddr};
use agentvetted_inspect::claim::ClaimChecker;
use agentvetted_inspect::request::{RequestVerifier, head_of};
use agentvetted_policy::{Policy, Verdict, reason};
use http::{Extensions, HeaderMap, HeaderName, Request, Response, StatusCode};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tower_layer::Layer;
use tower_service::Service;

/// Wraps a service so every request is verified and judged first.
#[derive(Clone)]
pub struct AgentVettedLayer {
    gate: Gate,
    challenge: Challenge,
}

impl AgentVettedLayer {
    /// Verify with `verifier` and decide with `policy`. Without
    /// [`Self::with_claims`], unsigned requests are rated `unknown`.
    #[must_use]
    pub fn new(verifier: RequestVerifier, policy: Policy) -> Self {
        Self {
            gate: Gate::new(verifier, policy),
            challenge: Challenge::default(),
        }
    }

    /// Ask for other components in the `Accept-Signature` header of a 403
    /// sent because a signature is required.
    #[must_use]
    pub fn with_challenge(mut self, challenge: Challenge) -> Self {
        self.challenge = challenge;
        self
    }

    /// Also check unsigned requests' `User-Agent` claims with `checker`,
    /// against the address `peer` finds. In axum, serve with
    /// `into_make_service_with_connect_info::<SocketAddr>()` and pass
    /// `|ext, _| ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip())`.
    /// Behind a proxy, read the address it sets, from a proxy you trust.
    #[must_use]
    pub fn with_claims<F>(mut self, checker: ClaimChecker, peer: F) -> Self
    where
        F: Fn(&Extensions, &HeaderMap) -> Option<IpAddr> + Send + Sync + 'static,
    {
        let peer: PeerAddr = Arc::new(peer);
        self.gate = self.gate.with_claims(checker, peer);
        self
    }
}

impl<S> Layer<S> for AgentVettedLayer {
    type Service = AgentVetted<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AgentVetted {
            inner,
            gate: self.gate.clone(),
            challenge: self.challenge.clone(),
        }
    }
}

/// The service made by [`AgentVettedLayer`].
#[derive(Clone)]
pub struct AgentVetted<S> {
    inner: S,
    gate: Gate,
    challenge: Challenge,
}

type Boxed<T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send>>;

impl<S, B, R> Service<Request<B>> for AgentVetted<S>
where
    S: Service<Request<B>, Response = Response<R>> + Clone + Send + 'static,
    S::Future: Send,
    B: Send + 'static,
    R: Default,
{
    type Response = Response<R>;
    type Error = S::Error;
    type Future = Boxed<Response<R>, S::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<B>) -> Self::Future {
        let ready = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, ready);
        let gate = self.gate.clone();
        let challenge = self.challenge.clone();
        let head = head_of(&req);
        let peer = gate.peer_of(&req);
        Box::pin(async move {
            let verdict = gate.judge(head, peer).await;
            if !verdict.proceeds() {
                return Ok(forbidden(&verdict, &challenge));
            }
            req.extensions_mut().insert(verdict);
            inner.call(req).await
        })
    }
}

/// A 403, with `Accept-Signature` when a signature would have let it in.
fn forbidden<R: Default>(verdict: &Verdict, challenge: &Challenge) -> Response<R> {
    let mut res = Response::new(R::default());
    *res.status_mut() = StatusCode::FORBIDDEN;
    if verdict.reason == reason::SIGNED_REQUEST_REQUIRED {
        let name = HeaderName::from_static("accept-signature");
        res.headers_mut().insert(name, challenge.header().clone());
    }
    res
}
