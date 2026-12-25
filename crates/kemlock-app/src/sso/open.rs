//! The server's own address for the provider's, which only Firefox's extension is given
//! ([`SsoConfig::opens_here_first`](crate::sso::SsoConfig::opens_here_first)). It holds the
//! provider's address sealed, so it sends a browser nowhere the server didn't choose at `start`.

use crate::ports::{Clock, SecretSeal};
use crate::sso::error::SsoError;
use crate::sso::state::{PURPOSE_OPEN, SsoAddress, open_value};

#[derive(Debug)]
pub struct SsoOpen<S, E> {
    pub seal: S,
    pub env: E,
}

impl<S: SecretSeal, E: Clock> SsoOpen<S, E> {
    /// The provider's address in `sealed`. `BadState` when the server didn't seal it, or the time
    /// for the sign-in is over. It may be opened again until then: Firefox asks for it once out of
    /// sight, to see whether the person is signed in already, and once in the window.
    pub fn execute(&self, sealed: &str) -> Result<String, SsoError> {
        let address: SsoAddress =
            open_value(&self.seal, PURPOSE_OPEN, sealed).ok_or(SsoError::BadState)?;
        if self.env.now().unix_timestamp() >= address.expires_at {
            return Err(SsoError::BadState);
        }
        Ok(address.url)
    }
}
