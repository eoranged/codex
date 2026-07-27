use std::any::TypeId;

use pretty_assertions::assert_eq;
use rmcp::service::ClientInitializeError;
use rmcp::transport::DynamicTransportError;
use rmcp::transport::streamable_http_client::InsufficientScopeError;
use rmcp::transport::streamable_http_client::StreamableHttpError;

use super::is_authentication_required_error;
use super::is_insufficient_oauth_scope_error;
use super::required_oauth_scope;
use crate::http_client_adapter::StreamableHttpClientAdapterError;

#[test]
fn insufficient_scope_initialization_error_requires_reauthentication() {
    let error = insufficient_scope_error(Some("files:read files:write"))
        .context("failed to initialize MCP server");

    assert!(is_authentication_required_error(&error));
    assert!(is_insufficient_oauth_scope_error(&error));
    assert_eq!(
        required_oauth_scope(&error),
        Some("files:read files:write".to_string())
    );
}

#[test]
fn insufficient_scope_without_advertised_scope_still_requires_reauthentication() {
    let error = insufficient_scope_error(/*required_scope*/ None);

    assert!(is_authentication_required_error(&error));
    assert!(is_insufficient_oauth_scope_error(&error));
    assert_eq!(required_oauth_scope(&error), None);
}

fn insufficient_scope_error(required_scope: Option<&str>) -> anyhow::Error {
    let transport_error =
        StreamableHttpError::<StreamableHttpClientAdapterError>::InsufficientScope(
            InsufficientScopeError::new(
                "Bearer error=\"insufficient_scope\"".to_string(),
                required_scope.map(str::to_string),
            ),
        );
    ClientInitializeError::TransportError {
        error: DynamicTransportError::from_parts(
            "streamable_http",
            TypeId::of::<()>(),
            Box::new(transport_error),
        ),
        context: "send initialize request".into(),
    }
    .into()
}
