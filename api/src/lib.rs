pub mod correlation;
pub mod ingest;

/// Frontend configuration exposed via `/.well-known/trustify`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FrontendInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oidc: Option<FrontendOidcInfo>,
}

/// OIDC configuration for frontend clients.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FrontendOidcInfo {
    pub issuer_url: String,
    pub client_id: String,
    pub scope: String,
    /// Optional logout endpoint override, including any fixed query parameters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_session_url: Option<String>,
    /// Name of the logout return URL parameter when it differs from the OIDC default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_logout_redirect_name: Option<String>,
}
