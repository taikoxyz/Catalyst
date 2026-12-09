use anyhow::Error;
use serde::Deserialize;
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

const METADATA_HOST_ENV: &str = "GCE_METADATA_HOST";
const DEFAULT_METADATA_HOST: &str = "metadata.google.internal";
const IDENTITY_PATH: &str = "/computeMetadata/v1/instance/service-accounts/default/identity";
/// A cached token is replaced once less than this much of its lifetime is left.
const REFRESH_MARGIN: Duration = Duration::from_secs(5 * 60);

/// Google ID token for one audience, fetched from the GCE metadata server.
pub struct IdTokenSource {
    http: reqwest::Client,
    identity_url: reqwest::Url,
    cached: Mutex<Option<CachedToken>>,
}

struct CachedToken {
    token: String,
    expires_at_sec: u64,
}

#[derive(Deserialize)]
struct ExpiryClaim {
    exp: u64,
}

impl IdTokenSource {
    pub fn new(http: reqwest::Client, audience: &str) -> Result<Self, Error> {
        let metadata_host =
            std::env::var(METADATA_HOST_ENV).unwrap_or_else(|_| DEFAULT_METADATA_HOST.to_string());
        Self::with_metadata_host(http, &metadata_host, audience)
    }

    fn with_metadata_host(
        http: reqwest::Client,
        metadata_host: &str,
        audience: &str,
    ) -> Result<Self, Error> {
        let identity_url = reqwest::Url::parse_with_params(
            &format!("http://{metadata_host}{IDENTITY_PATH}"),
            &[("audience", audience), ("format", "full")],
        )
        .map_err(|e| anyhow::anyhow!("Invalid metadata server URL: {e}"))?;
        Ok(Self {
            http,
            identity_url,
            cached: Mutex::new(None),
        })
    }

    pub async fn token(&self) -> Result<String, Error> {
        let mut cached = self.cached.lock().await;
        let now_sec = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        if let Some(cached) = cached.as_ref()
            && cached.expires_at_sec.saturating_sub(now_sec) > REFRESH_MARGIN.as_secs()
        {
            return Ok(cached.token.clone());
        }

        let token = self
            .http
            .get(self.identity_url.clone())
            .header("Metadata-Flavor", "Google")
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| anyhow::anyhow!("Failed to fetch ID token from metadata server: {e}"))?
            .text()
            .await?;
        // The signing service verifies the token. The client only reads its expiry.
        let expires_at_sec = jsonwebtoken::dangerous::insecure_decode::<ExpiryClaim>(&token)
            .map_err(|e| anyhow::anyhow!("Failed to read expiry of ID token: {e}"))?
            .claims
            .exp;
        *cached = Some(CachedToken {
            token: token.clone(),
            expires_at_sec,
        });
        Ok(token)
    }
}

impl fmt::Debug for IdTokenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdTokenSource")
            .field("identity_url", &self.identity_url)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use mockito::Matcher;
    use serde::Serialize;

    pub const AUDIENCE: &str = "https://signer.example/aud?x=1";

    #[derive(Serialize)]
    struct Claims {
        aud: &'static str,
        exp: u64,
    }

    pub fn fake_id_token(lifetime: Duration) -> String {
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = Claims {
            aud: AUDIENCE,
            exp: now_sec + lifetime.as_secs(),
        };
        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(b"test"),
        )
        .unwrap()
    }

    /// Fake metadata server endpoint that hands out `token` for `AUDIENCE`.
    pub fn identity_mock(server: &mut mockito::Server, token: &str) -> mockito::Mock {
        server
            .mock("GET", IDENTITY_PATH)
            .match_header("metadata-flavor", "Google")
            .match_query(Matcher::AllOf(vec![
                Matcher::UrlEncoded("audience".into(), AUDIENCE.into()),
                Matcher::UrlEncoded("format".into(), "full".into()),
            ]))
            .with_body(token)
    }

    async fn assert_two_tokens_take_fetches(token_lifetime: Duration, fetches: usize) {
        let mut server = mockito::Server::new_async().await;
        let token = fake_id_token(token_lifetime);
        let mock = identity_mock(&mut server, &token)
            .expect(fetches)
            .create_async()
            .await;
        let source = IdTokenSource::with_metadata_host(
            reqwest::Client::new(),
            &server.host_with_port(),
            AUDIENCE,
        )
        .unwrap();

        assert_eq!(source.token().await.unwrap(), token);
        assert_eq!(source.token().await.unwrap(), token);
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn reuses_token_until_five_minutes_before_expiry() {
        assert_two_tokens_take_fetches(Duration::from_secs(3600), 1).await;
    }

    #[tokio::test]
    async fn refetches_token_within_five_minutes_of_expiry() {
        assert_two_tokens_take_fetches(Duration::from_secs(60), 2).await;
    }
}
