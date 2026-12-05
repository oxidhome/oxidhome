//! Re-authorization of long-lived streams: the camera stream
//! ([`super::media_stream`]), the event tails (the WebSocket
//! `GET /api/v1/events/tail` and Connect `TailEvents`) and the wait of
//! MCP `events.subscribe`.
//!
//! A stream is authorized when it opens, then again every [`RECHECK`]
//! and on every token revocation or role update
//! ([`TokenStore::policy_changes`]), against the token's roles as they
//! stand then. A refusal ends the stream.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::{Interval, MissedTickBehavior};

use super::auth::actor_from_record;
use crate::auth::{InvocationContext, Principal, Transport};
use crate::state::TokenStore;

/// How often a running stream re-authorizes its caller.
pub(super) const RECHECK: Duration = Duration::from_mins(1);

/// The re-checks of one stream opened by token `token_id`.
pub(super) struct Reauth {
    tokens: Arc<TokenStore>,
    token_id: String,
    transport: Transport,
    policy: watch::Receiver<u64>,
    tick: Interval,
}

impl Reauth {
    /// Re-checks for a stream of `ctx`; `None` when it wasn't opened
    /// with a token.
    pub(super) fn of(tokens: Arc<TokenStore>, ctx: &InvocationContext) -> Option<Self> {
        let token_id = ctx.root().authority().token_id()?.to_owned();
        let transport = ctx.root().transport();
        let policy = tokens.policy_changes();
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + RECHECK, RECHECK);
        // Ticks missed during a slow send don't pile up into a burst
        // of database reads.
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Some(Self {
            tokens,
            token_id,
            transport,
            policy,
            tick,
        })
    }

    /// Resolves when the stream is due a re-check: every [`RECHECK`],
    /// and on a policy change. Cancel-safe, for a `select!` arm whose
    /// body calls [`Self::allowed`].
    pub(super) async fn due(&mut self) {
        tokio::select! {
            _ = self.tick.tick() => {}
            Ok(()) = self.policy.changed() => {}
        }
    }

    /// Whether `decide` still allows the token, with its roles as they
    /// stand now; `false` once it is revoked or gone. Call it once as
    /// the stream starts: a change before this watch was made is seen
    /// only by this read.
    pub(super) async fn allowed(
        &mut self,
        decide: impl FnOnce(&InvocationContext) -> bool,
    ) -> bool {
        // Seen before the read, so a change during it wakes `due` again.
        self.policy.borrow_and_update();
        let (tokens, id, transport) = (
            Arc::clone(&self.tokens),
            self.token_id.clone(),
            self.transport,
        );
        match tokio::task::spawn_blocking(move || current_ctx(&tokens, &id, transport)).await {
            Ok(Some(ctx)) => decide(&ctx),
            _ => false,
        }
    }
}

/// The invocation of token `token_id` as it stands now: its current
/// roles, `None` once it is revoked or gone. Blocks on the database.
pub(super) fn current_ctx(
    tokens: &TokenStore,
    token_id: &str,
    transport: Transport,
) -> Option<InvocationContext> {
    let rec = tokens.get(token_id).ok().flatten()?;
    if rec.revoked_ms.is_some() {
        return None;
    }
    let actor = actor_from_record(&rec, tokens);
    Some(InvocationContext::external(Principal::token(
        actor.kind(),
        &actor,
        transport,
    )))
}
