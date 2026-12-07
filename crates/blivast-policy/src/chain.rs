use std::panic::AssertUnwindSafe;

use async_trait::async_trait;
use blivast_core::{Message, MsgContext};
use futures::future::FutureExt;

use crate::decision::Decision;

/// Code used when an interceptor panics (fail-closed conversion).
pub const PANIC_DENY_CODE: i64 = -32000;

/// A single policy control. Implementations inspect a message in context
/// and return a [`Decision`].
#[async_trait]
pub trait Interceptor: Send + Sync {
    fn name(&self) -> &str;
    async fn inspect(&self, ctx: &MsgContext, msg: &Message) -> Decision;
}

/// Ordered set of interceptors evaluated as a fail-closed chain.
pub struct InterceptorChain {
    interceptors: Vec<Box<dyn Interceptor>>,
}

impl InterceptorChain {
    pub fn new(interceptors: Vec<Box<dyn Interceptor>>) -> Self {
        Self { interceptors }
    }

    /// Run the chain in order. The first non-`Allow` decision short-circuits.
    /// A `Mutate` threads its replacement message to later interceptors.
    /// A panic inside any `inspect` is caught and converted to `Deny`.
    pub async fn run(&self, ctx: &MsgContext, msg: &Message) -> Decision {
        let mut current = msg.clone();
        let mut mutated = false;

        for interceptor in &self.interceptors {
            let result = AssertUnwindSafe(interceptor.inspect(ctx, &current))
                .catch_unwind()
                .await;

            match result {
                Err(_) => {
                    return Decision::Deny {
                        code: PANIC_DENY_CODE,
                        reason: format!("interceptor '{}' panicked", interceptor.name()),
                    };
                }
                Ok(Decision::Allow) => {}
                Ok(deny @ Decision::Deny { .. }) => return deny,
                Ok(Decision::Mutate(new)) => {
                    current = new;
                    mutated = true;
                }
            }
        }

        if mutated {
            Decision::Mutate(current)
        } else {
            Decision::Allow
        }
    }
}
