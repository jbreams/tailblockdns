use std::iter;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use hickory_server::{
    net::{DnsError, NetError, runtime::Time, xfer::Protocol},
    proto::{
        op::{Header, HeaderCounts, MessageType, Metadata, OpCode, ResponseCode},
        rr::{Name, RData, Record, RecordType},
    },
    server::{Request, RequestHandler, ResponseHandler, ResponseInfo},
    zone_handler::MessageResponseBuilder,
};
use tracing::trace;

use crate::blocklist::PolicyAction;
use crate::model::BlockMode;
use crate::state::AppState;

const TSNET_TTL: u32 = 300;

pub struct DnsHandler {
    pub state: Arc<AppState>,
}

enum Action {
    Records(Vec<Record>),
    NoData,
}

#[async_trait]
impl RequestHandler for DnsHandler {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        response_handle: R,
    ) -> ResponseInfo {
        if request.metadata.message_type != MessageType::Query
            || request.metadata.op_code != OpCode::Query
        {
            return send_error(request, ResponseCode::NotImp, response_handle).await;
        }

        let Some(query) = request.queries.queries().first() else {
            return send_error(request, ResponseCode::FormErr, response_handle).await;
        };

        let src = request.src().ip();
        let qtype = query.query_type();
        let fqdn = query.name().to_string();
        let fqdn = fqdn.trim_end_matches('.');
        trace!(client = %src, name = fqdn, qtype = ?qtype, protocol = ?request.protocol(), "dns query");

        // 1. Tailnet MagicDNS-style names answered from the live peer map.
        if let Some(record) = self.maybe_local(fqdn, qtype) {
            return respond(self, request, record, response_handle).await;
        }

        // 2. Per-client blocklist / RPZ policy.
        if let Some(action) = self.state.policy_action(&src, fqdn) {
            trace!(client = %src, name = fqdn, ?action, "blocklist policy action");
            match action {
                PolicyAction::Passthru => {}
                PolicyAction::NxDomain => {
                    let mode = *self.state.block_mode.read().unwrap();
                    return match mode {
                        BlockMode::NXDomain => {
                            send_error(request, ResponseCode::NXDomain, response_handle).await
                        }
                        BlockMode::Sinkhole => {
                            let Ok(name) = fqdn_as_name(fqdn) else {
                                return send_error(
                                    request,
                                    ResponseCode::FormErr,
                                    response_handle,
                                )
                                .await;
                            };
                            let rdata = if src.is_ipv6() {
                                RData::AAAA(std::net::Ipv6Addr::UNSPECIFIED.into())
                            } else {
                                RData::A(std::net::Ipv4Addr::UNSPECIFIED.into())
                            };
                            let records = vec![Record::from_rdata(name, 60, rdata)];
                            send_records(request, &records, &[], &[], response_handle).await
                        }
                    };
                }
                // RPZ NODATA: empty answer, no error.
                PolicyAction::NoData => {
                    return send_records(request, &[], &[], &[], response_handle).await;
                }
                // RPZ DROP: send nothing at all; the client times out.
                PolicyAction::Drop => {
                    return serve_failed_response(request);
                }
                // RPZ TCP-ONLY: truncate UDP so the client retries over TCP.
                PolicyAction::TcpOnly => {
                    if request.protocol() == Protocol::Udp {
                        return send_truncated(request, response_handle).await;
                    }
                }
            }
        }

        // 3. Recursive lookup upstream (DNS-over-HTTPS, TTL-cached).
        let Ok(name) = fqdn_as_name(fqdn) else {
            return send_error(request, ResponseCode::FormErr, response_handle).await;
        };
        match self.state.resolver.lookup(name, qtype).await {
            Ok(lookup) => {
                let answers = lookup.answers().to_vec();
                let authorities = lookup.authorities().to_vec();
                let additionals = lookup.additionals().to_vec();
                trace!(
                    name = fqdn,
                    qtype = ?qtype,
                    answers = answers.len(),
                    "upstream answer"
                );
                send_records(
                    request,
                    &answers,
                    &authorities,
                    &additionals,
                    response_handle,
                )
                .await
            }
            Err(NetError::Dns(DnsError::NoRecordsFound(_))) => {
                // NODATA: name exists but has no records of the requested type.
                send_records(request, &[], &[], &[], response_handle).await
            }
            Err(NetError::Dns(DnsError::ResponseCode(ResponseCode::NXDomain))) => {
                send_error(request, ResponseCode::NXDomain, response_handle).await
            }
            Err(NetError::Dns(DnsError::ResponseCode(code))) => {
                send_error(request, code, response_handle).await
            }
            Err(_) => send_error(request, ResponseCode::ServFail, response_handle).await,
        }
    }
}

impl DnsHandler {
    /// Answer from the live tailnet peer map when the name is a peer's MagicDNS
    /// name. Returns `None` to fall through to normal processing.
    fn maybe_local(&self, fqdn: &str, qtype: RecordType) -> Option<Action> {
        let peers = self.state.peers.try_read().ok()?;
        let addrs = peers.addrs_for_fqdn(fqdn)?;
        if addrs.is_empty() {
            return Some(Action::NoData);
        }
        let name = fqdn_as_name(fqdn).ok()?;
        let records: Vec<Record> = match qtype {
            RecordType::A => addrs
                .iter()
                .filter_map(|ip| match *ip {
                    IpAddr::V4(v4) => Some(Record::from_rdata(
                        name.clone(),
                        TSNET_TTL,
                        RData::A(v4.into()),
                    )),
                    _ => None,
                })
                .collect(),
            RecordType::AAAA => addrs
                .iter()
                .filter_map(|ip| match *ip {
                    IpAddr::V6(v6) => Some(Record::from_rdata(
                        name.clone(),
                        TSNET_TTL,
                        RData::AAAA(v6.into()),
                    )),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        if records.is_empty() {
            Some(Action::NoData)
        } else {
            Some(Action::Records(records))
        }
    }
}

async fn respond<R: ResponseHandler>(
    _self: &DnsHandler,
    request: &Request,
    action: Action,
    response_handle: R,
) -> ResponseInfo {
    match action {
        Action::Records(records) => {
            send_records(request, &records, &[], &[], response_handle).await
        }
        Action::NoData => send_records(request, &[], &[], &[], response_handle).await,
    }
}

async fn send_error<R: ResponseHandler>(
    request: &Request,
    code: ResponseCode,
    mut response_handle: R,
) -> ResponseInfo {
    let response = MessageResponseBuilder::new(&request.queries, request.edns.as_ref())
        .error_msg(&request.metadata, code);
    match response_handle.send_response(response).await {
        Ok(info) => info,
        Err(_) => serve_failed_response(request),
    }
}

async fn send_records<R: ResponseHandler>(
    request: &Request,
    answers: &[Record],
    authorities: &[Record],
    additionals: &[Record],
    mut response_handle: R,
) -> ResponseInfo {
    let mut metadata = Metadata::response_from_request(&request.metadata);
    metadata.response_code = ResponseCode::NoError;
    metadata.recursion_available = true;

    let response = MessageResponseBuilder::new(&request.queries, request.edns.as_ref()).build(
        metadata,
        answers.iter(),
        authorities.iter(),
        iter::empty(),
        additionals.iter(),
    );
    match response_handle.send_response(response).await {
        Ok(info) => info,
        Err(_) => serve_failed_response(request),
    }
}

async fn send_truncated<R: ResponseHandler>(
    request: &Request,
    mut response_handle: R,
) -> ResponseInfo {
    let mut metadata = Metadata::response_from_request(&request.metadata);
    metadata.response_code = ResponseCode::NoError;
    metadata.truncation = true;
    let response = MessageResponseBuilder::new(&request.queries, request.edns.as_ref()).build(
        metadata,
        iter::empty(),
        iter::empty(),
        iter::empty(),
        iter::empty(),
    );
    match response_handle.send_response(response).await {
        Ok(info) => info,
        Err(_) => serve_failed_response(request),
    }
}

fn serve_failed_response(request: &Request) -> ResponseInfo {
    let mut metadata = Metadata::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    metadata.response_code = ResponseCode::ServFail;
    Header {
        metadata,
        counts: HeaderCounts::default(),
    }
    .into()
}

fn fqdn_as_name(fqdn: &str) -> Result<Name, hickory_server::proto::ProtoError> {
    Name::from_utf8(fqdn)
}
