//! Tenant-scoped Redis ACL provisioning.

use std::fmt;

/// Failure while connecting to Redis or applying the tenant ACL.
#[derive(Debug)]
pub struct RedisAclError(&'static str);

impl fmt::Display for RedisAclError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for RedisAclError {}

/// Applies the bounded tenant ACL over a TCP or Unix Redis endpoint.
pub async fn ensure_acl(
    address: &str,
    username: &str,
    password: &str,
    prefix: &str,
) -> Result<(), RedisAclError> {
    if let Some(path) = address.strip_prefix("unix:") {
        let mut stream = tokio::net::UnixStream::connect(path)
            .await
            .map_err(|_| RedisAclError("Redis ACL connection failed"))?;
        return send_acl(&mut stream, username, password, prefix).await;
    }
    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .map_err(|_| RedisAclError("Redis ACL connection failed"))?;
    send_acl(&mut stream, username, password, prefix).await
}

async fn send_acl<S>(
    stream: &mut S,
    username: &str,
    password: &str,
    prefix: &str,
) -> Result<(), RedisAclError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let arguments = acl_arguments(username, password, prefix);
    let mut command = format!("*{}\r\n", arguments.len());
    for argument in arguments {
        command.push_str(&format!("${}\r\n{}\r\n", argument.len(), argument));
    }
    tokio::io::AsyncWriteExt::write_all(stream, command.as_bytes())
        .await
        .map_err(|_| RedisAclError("Redis ACL write failed"))?;
    let mut response = [0_u8; 128];
    let count = tokio::io::AsyncReadExt::read(stream, &mut response)
        .await
        .map_err(|_| RedisAclError("Redis ACL response failed"))?;
    if !response[..count].starts_with(b"+OK") {
        return Err(RedisAclError("Redis rejected tenant ACL"));
    }
    Ok(())
}

/// Returns the exact bounded Redis ACL command arguments.
#[must_use]
pub fn acl_arguments(username: &str, password: &str, prefix: &str) -> Vec<String> {
    vec![
        "ACL".into(),
        "SETUSER".into(),
        username.into(),
        "reset".into(),
        "on".into(),
        format!(">{password}"),
        format!("~{prefix}*"),
        format!("&{prefix}*"),
        format!("&{prefix}/0.celery.pidbox"),
        "+@all".into(),
        "-@admin".into(),
        "-@dangerous".into(),
        "+eval".into(),
        "+eval_ro".into(),
        "+evalsha".into(),
        "+evalsha_ro".into(),
        "+script|exists".into(),
        "+script|load".into(),
        "+script|kill".into(),
    ]
}
