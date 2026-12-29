//! The JSON error shape every endpoint returns: `{"error": Name, "message": text}`.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub error: &'static str,
    pub message: String,
    /// A `WWW-Authenticate` value (OAuth resource-server errors).
    pub www_authenticate: Option<String>,
}

impl ApiError {
    pub fn new(status: StatusCode, error: &'static str, message: impl Into<String>) -> ApiError {
        ApiError {
            status,
            error,
            message: message.into(),
            www_authenticate: None,
        }
    }

    pub fn bad_request(error: &'static str, message: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::BAD_REQUEST, error, message)
    }

    /// Read the body of `req` as `T`, after the handler has authenticated it: handlers
    /// that take large bodies take the [`axum::extract::Request`] and call this, so
    /// nothing is buffered for an unauthenticated caller.
    pub async fn body<T, S>(req: axum::extract::Request, state: &S) -> Result<T, ApiError>
    where
        T: axum::extract::FromRequest<S>,
        T::Rejection: IntoResponse,
        S: Send + Sync,
    {
        T::from_request(req, state).await.map_err(|r| {
            let status = r.into_response().status();
            let error = if status == StatusCode::PAYLOAD_TOO_LARGE {
                "PayloadTooLarge"
            } else {
                "InvalidRequest"
            };
            ApiError::new(status, error, "the request body could not be read")
        })
    }

    pub fn internal(message: impl Into<String>) -> ApiError {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            message,
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut resp = (
            self.status,
            Json(json!({"error": self.error, "message": self.message})),
        )
            .into_response();
        if let Some(v) = self
            .www_authenticate
            .and_then(|v| axum::http::HeaderValue::from_str(&v).ok())
        {
            resp.headers_mut()
                .insert(axum::http::header::WWW_AUTHENTICATE, v);
        }
        resp
    }
}
