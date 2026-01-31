use serde::Deserialize;

/// Response data from /session/authenticator-request endpoint
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(crate) struct AuthenticatorData {
    #[serde(rename = "tokenUrl")]
    pub token_url: Option<String>,

    #[serde(rename = "ssoUrl")]
    pub sso_url: Option<String>,

    pub proof_key: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum AuthenticatorResponse {
    Success(super::GenericResponse<AuthenticatorData>),
    Failure(super::ErrorResponse),
}
