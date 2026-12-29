//! How the device reaches a hostname. The real seam is `https://{hostname}`; tests put a
//! mock internet behind it that follows the mock DNS to a runtime only once its
//! certificate is ready (S6).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use async_trait::async_trait;
use hickory_resolver::config::LookupIpStrategy;
use hickory_resolver::proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_resolver::proto::rr::{DNSClass, Name, RData, RecordType};
use hickory_resolver::TokioResolver;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use super::{CloudError, Net, RecordKind, Zone};

/// How long one nameserver gets to answer one query.
const NS_TIMEOUT: Duration = Duration::from_secs(3);

/// The public internet: a hostname is `https://{hostname}`. TLS and real DNS are
/// proven only by the live check (plan 4b, Task 11).
pub struct RealNet;

#[async_trait]
impl Net for RealNet {
    async fn url_for(&self, hostname: &str) -> Result<String, CloudError> {
        if hostname.is_empty() || hostname.contains(['/', ':', '@', ' ']) {
            return Err(CloudError::Invalid(format!("not a hostname: {hostname:?}")));
        }
        Ok(format!("https://{hostname}"))
    }

    async fn authoritative(
        &self,
        zone: &Zone,
        name: &str,
        kind: RecordKind,
        content: &str,
    ) -> Result<bool, CloudError> {
        // The zone's nameservers may serve other zones too: their word on a name
        // outside this one says nothing of this zone (B1-R5-1).
        if !zone.holds(name) {
            return Err(CloudError::Invalid(format!(
                "{name} is not in the zone {}",
                zone.name
            )));
        }
        authoritative_via(&system()?, 53, zone, name, kind, content).await
    }
}

/// [`RealNet::authoritative`] for a name in `zone`: the zone's nameservers (found
/// through `system` when the provider reported none) and their addresses are looked
/// up through `system`, and each nameserver is asked on `port`.
async fn authoritative_via(
    system: &TokioResolver,
    port: u16,
    zone: &Zone,
    name: &str,
    kind: RecordKind,
    content: &str,
) -> Result<bool, CloudError> {
    let servers = if zone.name_servers.is_empty() {
        ns_of(system, &zone.name).await?
    } else {
        zone.name_servers.clone()
    };
    if servers.is_empty() {
        return Err(dns_err(&zone.name, "no nameservers"));
    }
    for ns in &servers {
        // A nameserver's own address is stable: the system resolver may cache it.
        let ips = system
            .lookup_ip(fqdn(ns))
            .await
            .map_err(|e| dns_err(ns, &e.to_string()))?;
        // IPv4 first: a v6 address may not be routable from here.
        let mut ips: Vec<IpAddr> = ips.iter().collect();
        ips.sort_by_key(|ip| ip.is_ipv6());
        let addrs: Vec<SocketAddr> = ips.into_iter().map(|ip| (ip, port).into()).collect();
        if !ask_any(&addrs, name, kind, content).await? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn dns_err(name: &str, why: &str) -> CloudError {
    CloudError::Unreachable("dns", format!("{name}: {why}"))
}

fn fqdn(name: &str) -> String {
    format!("{}.", name.trim_end_matches('.'))
}

/// The system resolver, asking for a nameserver's v4 and v6 addresses both (B1-R3):
/// the default asks v6 first and stops there when it has one, which a v4-only
/// network cannot reach.
fn system() -> Result<TokioResolver, CloudError> {
    TokioResolver::builder_tokio()
        .and_then(|mut b| {
            b.options_mut().ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
            b.build()
        })
        .map_err(|e| dns_err("system resolver", &e.to_string()))
}

/// The zone's nameservers, by an NS lookup through the system resolver.
async fn ns_of(system: &TokioResolver, zone: &str) -> Result<Vec<String>, CloudError> {
    let l = system
        .lookup(fqdn(zone), RecordType::NS)
        .await
        .map_err(|e| dns_err(zone, &e.to_string()))?;
    Ok(l.answers()
        .iter()
        .filter_map(|r| match &r.data {
            RData::NS(ns) => Some(ns.0.to_ascii()),
            _ => None,
        })
        .collect())
}

/// Whether the nameserver at `addrs` (its addresses, in order) holds the record: each
/// address is tried in turn until one answers, so one that cannot be reached from
/// here (a v6 address off a v4-only network) moves on to the next (B1-R3). An error
/// only when none answers.
async fn ask_any(
    addrs: &[SocketAddr],
    name: &str,
    kind: RecordKind,
    content: &str,
) -> Result<bool, CloudError> {
    let mut last = dns_err(name, "no address");
    for addr in addrs {
        match ask(*addr, name, rtype(kind)).await {
            Ok(reply) => return holds(&reply, name, kind, content),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn rtype(kind: RecordKind) -> RecordType {
    match kind {
        RecordKind::Cname => RecordType::CNAME,
        RecordKind::A => RecordType::A,
        RecordKind::Aaaa => RecordType::AAAA,
        RecordKind::Txt => RecordType::TXT,
    }
}

/// `name`'s `rtype` question put to `server`: over UDP, then TCP if the answer was
/// truncated. The reply as the server sent it, header and all: a resolver's answer
/// may be synthesised, and hide whether it was authoritative (B1-R5).
async fn ask(server: SocketAddr, name: &str, rtype: RecordType) -> Result<Message, CloudError> {
    let err = |why: String| dns_err(&format!("{name} at {server}"), &why);
    let qname = Name::from_ascii(fqdn(name)).map_err(|e| err(e.to_string()))?;
    let mut q = Message::query();
    q.add_query(Query::query(qname.clone(), rtype));
    q.metadata.recursion_desired = false;
    let id = q.metadata.id;
    let bytes = q.to_vec().map_err(|e| err(e.to_string()))?;
    // The reply to this question: its id, a response to a query, and the question
    // itself echoed (RFC 5452 section 9.1, B1-R5-1).
    let ours = move |m: &Message| {
        m.metadata.id == id
            && m.metadata.message_type == MessageType::Response
            && m.metadata.op_code == OpCode::Query
            && matches!(&m.queries[..], [q] if q.name().to_lowercase() == qname.to_lowercase()
                && q.query_type() == rtype
                && q.query_class() == DNSClass::IN)
    };
    let udp = async {
        let local: SocketAddr = match server {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let sock = UdpSocket::bind(local).await?;
        sock.connect(server).await?;
        sock.send(&bytes).await?;
        let mut buf = vec![0u8; 4096];
        loop {
            let n = sock.recv(&mut buf).await?;
            // Anything that is not the reply to this question is not an answer.
            match Message::from_vec(&buf[..n]) {
                Ok(m) if ours(&m) => return Ok::<_, std::io::Error>(Some(m)),
                Ok(_) => {}
                // Cut off mid-record, it does not decode; a header with our id that
                // says it is truncated still sends the question to TCP (B1-R5-1).
                Err(_) if truncated_reply_to(&buf[..n], id) => return Ok(None),
                Err(_) => {}
            }
        }
    };
    let reply = tokio::time::timeout(NS_TIMEOUT, udp)
        .await
        .map_err(|_| err("no answer".into()))?
        .map_err(|e| err(e.to_string()))?;
    if let Some(reply) = reply.filter(|r| !r.metadata.truncation) {
        return Ok(reply);
    }
    let tcp = async {
        let mut s = TcpStream::connect(server).await?;
        let len = u16::try_from(bytes.len()).map_err(std::io::Error::other)?;
        s.write_all(&len.to_be_bytes()).await?;
        s.write_all(&bytes).await?;
        let mut len = [0u8; 2];
        s.read_exact(&mut len).await?;
        let mut buf = vec![0u8; usize::from(u16::from_be_bytes(len))];
        s.read_exact(&mut buf).await?;
        Message::from_vec(&buf).map_err(std::io::Error::other)
    };
    let reply = tokio::time::timeout(NS_TIMEOUT, tcp)
        .await
        .map_err(|_| err("no answer over TCP".into()))?
        .map_err(|e| err(e.to_string()))?;
    if !ours(&reply) {
        return Err(err("a reply to another question".into()));
    }
    if reply.metadata.truncation {
        return Err(err("the answer over TCP was truncated".into()));
    }
    Ok(reply)
}

/// Whether `b`'s header is a response with `id` whose TC bit is set.
fn truncated_reply_to(b: &[u8], id: u16) -> bool {
    b.len() >= 12 && u16::from_be_bytes([b[0], b[1]]) == id && b[2] & 0x80 != 0 && b[2] & 0x02 != 0
}

/// Whether `reply` holds `name`'s `kind` record with `content`: only an authoritative
/// answer (AA) counts, and only a record whose owner is `name` itself, in any letter
/// case, with or without the root's dot; a record reached through a CNAME is the
/// target's, not `name`'s (B1-R5). NXDOMAIN and an empty answer are "not yet".
fn holds(reply: &Message, name: &str, kind: RecordKind, content: &str) -> Result<bool, CloudError> {
    match reply.metadata.response_code {
        ResponseCode::NoError => {}
        ResponseCode::NXDomain => return Ok(false),
        rc => return Err(dns_err(name, &format!("answered {rc}"))),
    }
    if !reply.metadata.authoritative {
        return Ok(false);
    }
    let bare = |a: &str| a.trim_end_matches('.').to_ascii_lowercase();
    let owner = bare(name);
    let ip_is = |a: IpAddr| content.parse::<IpAddr>().is_ok_and(|c| c == a);
    Ok(reply
        .answers
        .iter()
        .filter(|r| bare(&r.name.to_ascii()) == owner)
        .any(|r| match (&r.data, kind) {
            (RData::CNAME(c), RecordKind::Cname) => bare(&c.0.to_ascii()) == bare(content),
            (RData::A(a), RecordKind::A) => ip_is(IpAddr::V4(a.0)),
            (RData::AAAA(a), RecordKind::Aaaa) => ip_is(IpAddr::V6(a.0)),
            (RData::TXT(t), RecordKind::Txt) => {
                let v: String = t
                    .txt_data
                    .iter()
                    .map(|c| String::from_utf8_lossy(c))
                    .collect();
                v == content.trim_matches('"')
            }
            _ => false,
        }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::op::OpCode;
    use hickory_resolver::proto::rr::rdata::{A, AAAA, CNAME, TXT};
    use hickory_resolver::proto::rr::Record;
    use tokio::net::TcpListener;

    const HOST: &str = "pds.example.com";
    const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);

    fn n(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    /// `r` on the wire as the reply to `q`: its id, and its question.
    fn wire(q: &Message, mut r: Message) -> Vec<u8> {
        r.metadata.id = q.metadata.id;
        if r.queries.is_empty() {
            r.add_queries(q.queries.iter().cloned());
        }
        r.to_vec().unwrap()
    }

    /// A nameserver on loopback UDP that sends `packets(question)` for each question.
    async fn udp_on(sock: UdpSocket, packets: impl Fn(&Message) -> Vec<Vec<u8>> + Send + 'static) {
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((len, from)) = sock.recv_from(&mut buf).await {
                let q = Message::from_vec(&buf[..len]).unwrap();
                for p in packets(&q) {
                    let _ = sock.send_to(&p, from).await;
                }
            }
        });
    }

    /// A nameserver on loopback UDP that answers every question with `reply(question)`.
    async fn server(reply: impl Fn(&Message) -> Message + Send + 'static) -> SocketAddr {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = sock.local_addr().unwrap();
        udp_on(sock, move |q| vec![wire(q, reply(q))]).await;
        addr
    }

    /// A nameserver on one loopback port, over UDP (`udp`'s packets) and TCP (`tcp`'s
    /// reply).
    async fn both(
        udp: impl Fn(&Message) -> Vec<Vec<u8>> + Send + 'static,
        tcp: impl Fn(&Message) -> Message + Send + Sync + 'static,
    ) -> SocketAddr {
        let (sock, listener) = loop {
            let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port = sock.local_addr().unwrap().port();
            if let Ok(l) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
                break (sock, l);
            }
        };
        let addr = sock.local_addr().unwrap();
        udp_on(sock, udp).await;
        let tcp = std::sync::Arc::new(tcp);
        tokio::spawn(async move {
            while let Ok((mut c, _)) = listener.accept().await {
                let tcp = tcp.clone();
                tokio::spawn(async move {
                    let mut len = [0u8; 2];
                    c.read_exact(&mut len).await.unwrap();
                    let mut buf = vec![0u8; usize::from(u16::from_be_bytes(len))];
                    c.read_exact(&mut buf).await.unwrap();
                    let q = Message::from_vec(&buf).unwrap();
                    let r = wire(&q, tcp(&q));
                    let n = u16::try_from(r.len()).unwrap().to_be_bytes();
                    c.write_all(&n).await.unwrap();
                    c.write_all(&r).await.unwrap();
                });
            }
        });
        addr
    }

    fn truncated() -> Message {
        let mut m = reply(true, ResponseCode::NoError, vec![]);
        m.metadata.truncation = true;
        m
    }

    fn held() -> Message {
        reply(true, ResponseCode::NoError, vec![a("pds.example.com.", IP)])
    }

    fn reply(aa: bool, rc: ResponseCode, answers: Vec<Record>) -> Message {
        let mut m = Message::response(0, OpCode::Query);
        m.metadata.authoritative = aa;
        m.metadata.response_code = rc;
        m.add_answers(answers);
        m
    }

    fn a(owner: &str, ip: Ipv4Addr) -> Record {
        Record::from_rdata(n(owner), 300, RData::A(A(ip)))
    }

    async fn asked(r: Message, name: &str, kind: RecordKind, content: &str) -> bool {
        let addr = server(move |_| r.clone()).await;
        let reply = ask(addr, name, rtype(kind)).await.unwrap();
        holds(&reply, name, kind, content).unwrap()
    }

    #[tokio::test]
    async fn an_authoritative_answer_holds() {
        let r = reply(true, ResponseCode::NoError, vec![a("pds.example.com.", IP)]);
        assert!(asked(r, HOST, RecordKind::A, "192.0.2.7").await);
    }

    #[tokio::test]
    async fn a_non_authoritative_answer_does_not() {
        let r = reply(
            false,
            ResponseCode::NoError,
            vec![a("pds.example.com.", IP)],
        );
        assert!(!asked(r, HOST, RecordKind::A, "192.0.2.7").await);
    }

    #[tokio::test]
    async fn an_a_record_reached_through_a_cname_is_not_the_names() {
        let r = reply(
            true,
            ResponseCode::NoError,
            vec![
                Record::from_rdata(
                    n("pds.example.com."),
                    300,
                    RData::CNAME(CNAME(n("elsewhere.example.net."))),
                ),
                a("elsewhere.example.net.", IP),
            ],
        );
        assert!(!asked(r, HOST, RecordKind::A, "192.0.2.7").await);
    }

    #[tokio::test]
    async fn nxdomain_and_nodata_are_not_yet() {
        let r = reply(true, ResponseCode::NXDomain, vec![]);
        assert!(!asked(r, HOST, RecordKind::A, "192.0.2.7").await);
        let r = reply(true, ResponseCode::NoError, vec![]);
        assert!(!asked(r, HOST, RecordKind::A, "192.0.2.7").await);
    }

    #[tokio::test]
    async fn a_refusal_is_an_error() {
        let addr = server(|_| reply(false, ResponseCode::Refused, vec![])).await;
        let reply = ask(addr, HOST, RecordType::A).await.unwrap();
        assert!(holds(&reply, HOST, RecordKind::A, "192.0.2.7").is_err());
    }

    #[tokio::test]
    async fn letter_case_and_the_roots_dot_do_not_matter() {
        let r = reply(true, ResponseCode::NoError, vec![a("PDS.Example.COM.", IP)]);
        assert!(asked(r, "pds.example.com.", RecordKind::A, "192.0.2.7").await);
        let r = reply(
            true,
            ResponseCode::NoError,
            vec![Record::from_rdata(
                n("pds.example.com."),
                300,
                RData::CNAME(CNAME(n("PDS-ABC.fly.dev."))),
            )],
        );
        assert!(asked(r, "PDS.example.com", RecordKind::Cname, "pds-abc.fly.dev").await);
    }

    /// B1-R3. A nameserver's address that does not answer (a v6 one off a v4-only
    /// network, one down) moves on to its next address.
    #[tokio::test]
    async fn an_unreachable_address_moves_on_to_the_next() {
        let dead = {
            let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            s.local_addr().unwrap()
        };
        let r = reply(true, ResponseCode::NoError, vec![a("pds.example.com.", IP)]);
        let live = server(move |_| r.clone()).await;
        let held = ask_any(&[dead, live], HOST, RecordKind::A, "192.0.2.7").await;
        assert!(held.unwrap());
        assert!(ask_any(&[dead], HOST, RecordKind::A, "192.0.2.7")
            .await
            .is_err());
    }

    /// B1-R5-1. A truncated UDP answer is asked again over TCP.
    #[tokio::test]
    async fn a_truncated_answer_is_asked_again_over_tcp() {
        let addr = both(|q| vec![wire(q, truncated())], |_| held()).await;
        let reply = ask(addr, HOST, RecordType::A).await.unwrap();
        assert!(holds(&reply, HOST, RecordKind::A, "192.0.2.7").unwrap());
    }

    /// B1-R5-1. A UDP answer cut off mid-record does not decode, but its header says
    /// truncated: TCP, not a wait for an answer that never comes.
    #[tokio::test]
    async fn a_truncated_answer_that_does_not_decode_is_asked_over_tcp() {
        let addr = both(
            |q| {
                let mut b = wire(q, held());
                b[2] |= 0x02;
                b.truncate(b.len() - 3);
                assert!(Message::from_vec(&b).is_err());
                vec![b]
            },
            |_| held(),
        )
        .await;
        let reply = ask(addr, HOST, RecordType::A).await.unwrap();
        assert!(holds(&reply, HOST, RecordKind::A, "192.0.2.7").unwrap());
    }

    /// B1-R5-1. A TCP answer that says it is truncated is no answer.
    #[tokio::test]
    async fn a_truncated_tcp_answer_is_an_error() {
        let addr = both(
            |q| vec![wire(q, truncated())],
            |_| {
                let mut m = held();
                m.metadata.truncation = true;
                m
            },
        )
        .await;
        let e = ask(addr, HOST, RecordType::A).await.unwrap_err();
        assert!(e.to_string().contains("truncated"), "{e}");
    }

    /// B1-R5-1. A reply with another id is passed over for the one with ours.
    #[tokio::test]
    async fn a_wrong_id_is_passed_over_for_the_right_one() {
        let addr = server_raw(|q| {
            let mut wrong = held();
            wrong.metadata.id = q.metadata.id ^ 1;
            wrong.add_queries(q.queries.iter().cloned());
            vec![wrong.to_vec().unwrap(), wire(q, held())]
        })
        .await;
        let reply = ask(addr, HOST, RecordType::A).await.unwrap();
        assert!(holds(&reply, HOST, RecordKind::A, "192.0.2.7").unwrap());
    }

    /// B1-R5-1. Our id on an answer to another question, or another opcode, is not
    /// an answer to ours.
    #[tokio::test]
    async fn an_answer_to_another_question_is_not_ours() {
        let other = server(|_| {
            let mut m = held();
            m.add_query(Query::query(n("other.example.com."), RecordType::A));
            m
        })
        .await;
        let other_type = server(|_| {
            let mut m = held();
            m.add_query(Query::query(n("pds.example.com."), RecordType::AAAA));
            m
        })
        .await;
        let other_op = server(|_| {
            let mut m = held();
            m.metadata.op_code = OpCode::Status;
            m
        })
        .await;
        for addr in [other, other_type, other_op] {
            assert!(ask(addr, HOST, RecordType::A).await.is_err(), "{addr}");
        }
    }

    #[tokio::test]
    async fn aaaa_and_txt_answers_hold() {
        let v6: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let r = reply(
            true,
            ResponseCode::NoError,
            vec![Record::from_rdata(
                n("pds.example.com."),
                300,
                RData::AAAA(AAAA(v6)),
            )],
        );
        assert!(asked(r.clone(), HOST, RecordKind::Aaaa, "2001:db8::7").await);
        assert!(!asked(r, HOST, RecordKind::Aaaa, "2001:db8::8").await);
        let r = reply(
            true,
            ResponseCode::NoError,
            vec![Record::from_rdata(
                n("_atproto.pds.example.com."),
                300,
                RData::TXT(TXT::try_new(["did=did:plc:abc".as_bytes()].into_iter()).unwrap()),
            )],
        );
        let name = "_atproto.pds.example.com";
        assert!(asked(r.clone(), name, RecordKind::Txt, "did=did:plc:abc").await);
        assert!(!asked(r, name, RecordKind::Txt, "did=did:plc:xyz").await);
    }

    /// B1-R5-1. A name outside the zone is not the zone's nameservers' to answer.
    #[tokio::test]
    async fn a_name_outside_the_zone_is_refused() {
        let zone = Zone {
            id: "z".into(),
            name: "example.com".into(),
            name_servers: vec!["ns.example.com".into()],
        };
        let e = RealNet
            .authoritative(&zone, "pds.other.net", RecordKind::A, "192.0.2.7")
            .await
            .unwrap_err();
        assert!(e.to_string().contains("not in the zone"), "{e}");
    }

    /// A nameserver on loopback UDP that sends `packets(question)`.
    async fn server_raw(packets: impl Fn(&Message) -> Vec<Vec<u8>> + Send + 'static) -> SocketAddr {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = sock.local_addr().unwrap();
        udp_on(sock, packets).await;
        addr
    }

    #[tokio::test]
    async fn a_reply_to_another_question_is_ignored() {
        let addr = server(|_| {
            let mut m = reply(true, ResponseCode::NoError, vec![a("pds.example.com.", IP)]);
            m.metadata.message_type = MessageType::Query;
            m
        })
        .await;
        assert!(ask(addr, HOST, RecordType::A).await.is_err());
    }

    /// A resolver that asks only the nameserver at `addr`.
    fn resolver_at(addr: SocketAddr) -> TokioResolver {
        use hickory_resolver::config::{NameServerConfig, ResolverConfig};
        use hickory_resolver::net::runtime::TokioRuntimeProvider;
        let mut ns = NameServerConfig::udp_and_tcp(addr.ip());
        for c in &mut ns.connections {
            c.port = addr.port();
        }
        let config = ResolverConfig::from_name_servers(vec![ns]);
        let mut b = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        b.options_mut().ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        b.build().unwrap()
    }

    /// example.com's one nameserver, ns1.example.com, on loopback: it answers the NS
    /// question, its own address (127.0.0.1) and pds.example.com's A record (`IP`);
    /// any other name does not exist.
    fn example_com(q: &Message) -> Message {
        use hickory_resolver::proto::rr::rdata::NS;
        let [query] = &q.queries[..] else {
            return reply(true, ResponseCode::FormErr, vec![]);
        };
        let name = query.name().to_ascii().to_ascii_lowercase();
        match (name.as_str(), query.query_type()) {
            ("example.com.", RecordType::NS) => reply(
                true,
                ResponseCode::NoError,
                vec![
                    Record::from_rdata(
                        n("example.com."),
                        300,
                        RData::NS(NS(n("ns1.example.com."))),
                    ),
                    // Not a nameserver: passed over.
                    a("example.com.", Ipv4Addr::new(192, 0, 2, 99)),
                ],
            ),
            ("ns1.example.com.", RecordType::A) => reply(
                true,
                ResponseCode::NoError,
                vec![a("ns1.example.com.", Ipv4Addr::LOCALHOST)],
            ),
            ("ns1.example.com.", _) => reply(true, ResponseCode::NoError, vec![]),
            ("pds.example.com.", RecordType::A) => held(),
            _ => reply(true, ResponseCode::NXDomain, vec![]),
        }
    }

    /// A zone the provider reported no nameservers for: they are found by an NS
    /// lookup, NS records only, and each is asked for the record.
    #[tokio::test]
    async fn a_zones_nameservers_are_found_by_an_ns_lookup() {
        let addr = both(|q| vec![wire(q, example_com(q))], example_com).await;
        let system = resolver_at(addr);
        assert_eq!(
            ns_of(&system, "example.com").await.unwrap(),
            vec!["ns1.example.com.".to_string()]
        );
        let zone = Zone {
            id: "z".into(),
            name: "example.com".into(),
            name_servers: vec![],
        };
        let at = |content: &'static str| {
            let (system, zone) = (&system, &zone);
            async move {
                authoritative_via(system, addr.port(), zone, HOST, RecordKind::A, content).await
            }
        };
        assert!(at("192.0.2.7").await.unwrap(), "held");
        assert!(!at("192.0.2.8").await.unwrap(), "another address");
    }

    /// A zone whose NS lookup names no nameserver is an error, not a record held.
    #[tokio::test]
    async fn a_zone_without_nameservers_is_an_error() {
        let addr = both(
            |q| vec![wire(q, reply(true, ResponseCode::NoError, vec![]))],
            |_| reply(true, ResponseCode::NoError, vec![]),
        )
        .await;
        let zone = Zone {
            id: "z".into(),
            name: "example.com".into(),
            name_servers: vec![],
        };
        let r = authoritative_via(
            &resolver_at(addr),
            addr.port(),
            &zone,
            HOST,
            RecordKind::A,
            "192.0.2.7",
        )
        .await;
        assert!(r.is_err(), "{r:?}");
    }

    /// Only a response with our id and the TC bit set is a truncated reply to us.
    #[test]
    fn a_truncated_reply_is_a_response_with_our_id_and_tc() {
        let h = |id: u16, flags: u8| {
            let mut b = vec![0u8; 12];
            b[..2].copy_from_slice(&id.to_be_bytes());
            b[2] = flags;
            b
        };
        assert!(truncated_reply_to(&h(7, 0x82), 7));
        assert!(!truncated_reply_to(&h(8, 0x82), 7), "another id");
        assert!(
            !truncated_reply_to(&h(7, 0x02), 7),
            "a query, not a response"
        );
        assert!(!truncated_reply_to(&h(7, 0x80), 7), "not truncated");
        assert!(
            !truncated_reply_to(&h(7, 0x82)[..11], 7),
            "shorter than a header"
        );
    }

    /// An undecodable UDP packet that is not a truncated reply to us is passed over
    /// for the answer that follows it, not a reason to ask over TCP.
    #[tokio::test]
    async fn an_undecodable_packet_that_is_not_truncated_is_passed_over() {
        let addr = both(
            |q| {
                let mut b = wire(q, held());
                b.truncate(b.len() - 3);
                assert!(Message::from_vec(&b).is_err());
                vec![b, wire(q, held())]
            },
            // Over TCP the record is not there: asking it would be wrong.
            |_| reply(true, ResponseCode::NoError, vec![]),
        )
        .await;
        let reply = ask(addr, HOST, RecordType::A).await.unwrap();
        assert!(holds(&reply, HOST, RecordKind::A, "192.0.2.7").unwrap());
    }
}
