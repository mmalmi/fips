//! TCP candidate selection and timeout policy.
use super::{Duration, SocketAddr, TcpStream, TransportError, trace};

pub(super) enum DialBudget {
    // Preserve the public connect-on-send policy.
    PerAddress(Duration),
    Until(tokio::time::Instant),
}

pub(super) async fn connect_to_any_addr(
    socket_addrs: &[SocketAddr],
    budget: DialBudget,
    host_network: Option<&dyn crate::host_network::HostNetwork>,
) -> Result<TcpStream, TransportError> {
    let mut last_error = None;
    for socket_addr in socket_addrs {
        let now = tokio::time::Instant::now();
        let deadline = match budget {
            DialBudget::PerAddress(duration) => now + duration,
            // timeout_at polls the future first. Do not open another socket
            // if DNS or an earlier candidate has already used the budget.
            DialBudget::Until(end) if now >= end => return Err(TransportError::Timeout),
            DialBudget::Until(end) => end,
        };
        match tokio::time::timeout_at(
            deadline,
            crate::host_network::connect_tcp(host_network, *socket_addr),
        )
        .await
        {
            Ok(Ok(stream)) => {
                if let DialBudget::Until(end) = budget
                    && tokio::time::Instant::now() >= end
                {
                    return Err(TransportError::Timeout);
                }
                return Ok(stream);
            }
            Ok(Err(error)) => {
                trace!(
                    remote_addr = %socket_addr,
                    error = %error,
                    "TCP connect candidate failed"
                );
                last_error = Some(TransportError::ConnectionRefused);
            }
            Err(_) => {
                trace!(
                    remote_addr = %socket_addr,
                    "TCP connect candidate timed out"
                );
                last_error = Some(TransportError::Timeout);
            }
        }
    }
    Err(last_error
        .unwrap_or_else(|| TransportError::InvalidAddress("no TCP addresses to dial".to_string())))
}
