use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

use crate::{SnowflakeError, error};

/// Generate a cryptographically secure proof key (32 bytes, base64 encoded)
pub fn generate_proof_key() -> String {
    use base64::Engine;

    let mut randomness = [0u8; 32];
    getrandom::fill(&mut randomness).expect("failed to generate random bytes");
    base64::engine::general_purpose::STANDARD.encode(randomness)
}

/// Create a local TCP listener on localhost with a random available port
pub fn create_local_listener() -> Result<(TcpListener, u16), SnowflakeError> {
    // bind to port 0 to get a random available port
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| error!("failed to bind local listener: {}", e))?;

    let port = listener
        .local_addr()
        .map_err(|e| error!("failed to get local address: {}", e))?
        .port();

    Ok((listener, port))
}

/// Wait for the browser callback and extract the token
///
/// The callback comes as: GET /?token=<url_encoded_token> HTTP/1.1
pub fn wait_for_token(listener: TcpListener) -> Result<String, SnowflakeError> {
    // accept a single connection
    let (mut stream, _addr) = listener
        .accept()
        .map_err(|e| error!("failed to accept connection: {}", e))?;

    let mut reader = BufReader::new(&stream);
    let mut request_line = String::new();
    reader
        .read_line(&mut request_line)
        .map_err(|e| error!("failed to read request: {}", e))?;

    // parse the token from: GET /?token=<token> HTTP/1.1
    let token = extract_token_from_request(&request_line)?;

    // send a response that auto-closes after 1 second
    let response = "HTTP/1.1 200 OK\r\n\
        Content-Type: text/html\r\n\
        Connection: close\r\n\
        \r\n\
        <html><head><title>Authentication Complete</title></head><body>\
        <h2>Authentication successful!</h2>\
        <p>This window will close automatically...</p>\
        <script>setTimeout(function() { window.close(); }, 1000);</script>\
        </body></html>";

    let _ = stream.write_all(response.as_bytes());

    Ok(token)
}

/// Extract the token from the request line
fn extract_token_from_request(request_line: &str) -> Result<String, SnowflakeError> {
    // request_line looks like: GET /?token=<token> HTTP/1.1
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(error!("invalid request format"));
    }

    let path = parts[1]; // /?token=<token>

    if !path.starts_with("/?token=") {
        return Err(error!("missing token in callback URL: {}", path));
    }

    let encoded_token = &path[8..]; // skip "/?token="

    // URL decode the token
    let token = urlencoding::decode(encoded_token)
        .map_err(|e| error!("failed to URL decode token: {}", e))?
        .into_owned();

    Ok(token)
}

/// Open the SSO URL in the default browser
pub fn open_browser(url: &str) -> Result<(), SnowflakeError> {
    open::that(url).map_err(|e| error!("failed to open browser: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_token() {
        let request = "GET /?token=abc123 HTTP/1.1";
        let token = extract_token_from_request(request).unwrap();
        assert_eq!(token, "abc123");
    }

    #[test]
    fn test_extract_token_url_encoded() {
        let request = "GET /?token=abc%20123 HTTP/1.1";
        let token = extract_token_from_request(request).unwrap();
        assert_eq!(token, "abc 123");
    }

    #[test]
    fn test_generate_proof_key() {
        let key = generate_proof_key();
        // base64 of 32 bytes is 44 characters
        assert_eq!(key.len(), 44);
    }
}
