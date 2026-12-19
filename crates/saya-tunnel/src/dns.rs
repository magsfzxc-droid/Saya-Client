//! Minimal DNS message codec and the fake-IP responder.
//!
//! Only what the tunnelling DNS interceptor needs is implemented: parse the
//! first question and build a reply. `A` questions are answered with a fake IP,
//! `AAAA` gets an empty `NOERROR` answer (IPv6 is not tunnelled) and every other
//! type is answered with `NOTIMP`.

use std::net::Ipv4Addr;

use crate::fakeip::FakeIpTable;

/// DNS record type `A`.
pub const TYPE_A: u16 = 1;
/// DNS record type `AAAA`.
pub const TYPE_AAAA: u16 = 28;
/// DNS class `IN`.
pub const CLASS_IN: u16 = 1;

const FLAG_RESPONSE: u16 = 0x8000;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
const RCODE_NOERROR: u16 = 0;
const RCODE_NXDOMAIN: u16 = 3;
const RCODE_NOTIMP: u16 = 4;

/// A parsed DNS question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    /// Message identifier.
    pub id: u16,
    /// Lowercased question name.
    pub name: String,
    /// Question type (`A`, `AAAA`, ...).
    pub qtype: u16,
    /// Question class (usually `IN`).
    pub qclass: u16,
    /// Byte offset just past the question (start of the answer section).
    pub question_end: usize,
}

/// How a DNS query should be answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsAnswer {
    /// Answer an `A` query with this fake IP.
    Address(Ipv4Addr),
    /// Empty `NOERROR` answer (`AAAA` and unsupported classes).
    Empty,
    /// `NOTIMP` answer (unsupported record type).
    NotImplemented,
}

/// Parse the first question of a DNS message.
pub fn parse_query(msg: &[u8]) -> Option<DnsQuery> {
    if msg.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if qdcount == 0 {
        return None;
    }
    let (name, after_name) = read_name(msg, 12)?;
    if after_name + 4 > msg.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([msg[after_name], msg[after_name + 1]]);
    let qclass = u16::from_be_bytes([msg[after_name + 2], msg[after_name + 3]]);
    Some(DnsQuery {
        id,
        name: name.to_ascii_lowercase(),
        qtype,
        qclass,
        question_end: after_name + 4,
    })
}

fn read_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut after = start;
    let mut jumped = false;
    let mut guard = 0usize;
    loop {
        if pos >= msg.len() {
            return None;
        }
        let len = msg[pos];
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= msg.len() {
                return None;
            }
            let pointer = (((len as usize) & 0x3F) << 8) | msg[pos + 1] as usize;
            if !jumped {
                after = pos + 2;
                jumped = true;
            }
            pos = pointer;
            guard += 1;
            if guard > 128 {
                return None;
            }
            continue;
        }
        let label_len = len as usize;
        if label_len == 0 {
            if !jumped {
                after = pos + 1;
            }
            break;
        }
        if label_len > 63 || pos + 1 + label_len > msg.len() {
            return None;
        }
        let label = String::from_utf8_lossy(&msg[pos + 1..pos + 1 + label_len]).into_owned();
        labels.push(label);
        if labels.len() > 128 {
            return None;
        }
        pos += 1 + label_len;
        if !jumped {
            after = pos;
        }
    }
    Some((labels.join("."), after))
}

fn header(id: u16, flags: u16, ancount: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out
}

fn flags(rcode: u16) -> u16 {
    FLAG_RESPONSE | FLAG_RD | FLAG_RA | (rcode & 0x000F)
}

/// Build an `A` answer for the question bytes in `msg[12..query.question_end]`.
pub fn build_address_response(msg: &[u8], query: &DnsQuery, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut out = header(query.id, flags(RCODE_NOERROR), 1);
    out.extend_from_slice(&msg[12..query.question_end]);
    out.push(0xC0);
    out.push(0x0C); // pointer to the question name
    out.extend_from_slice(&TYPE_A.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
    out
}

/// Build an empty response with `ANCOUNT = 0` and the given `RCODE`.
pub fn build_empty_response(msg: &[u8], query: &DnsQuery, rcode: u16) -> Vec<u8> {
    let mut out = header(query.id, flags(rcode), 0);
    out.extend_from_slice(&msg[12..query.question_end]);
    out
}

/// Decide how to answer a query (allocating a fake IP for `A`).
pub fn classify(query: &DnsQuery, table: &mut FakeIpTable, now: f64) -> DnsAnswer {
    if query.qclass != CLASS_IN {
        return DnsAnswer::Empty;
    }
    match query.qtype {
        TYPE_A => DnsAnswer::Address(table.assign(&query.name, now)),
        TYPE_AAAA => DnsAnswer::Empty,
        _ => DnsAnswer::NotImplemented,
    }
}

/// Respond to a raw DNS query message, or `None` when it is malformed.
pub fn respond(msg: &[u8], table: &mut FakeIpTable, now: f64, ttl: u32) -> Option<Vec<u8>> {
    let query = parse_query(msg)?;
    Some(match classify(&query, table, now) {
        DnsAnswer::Address(ip) => build_address_response(msg, &query, ip, ttl),
        DnsAnswer::Empty => build_empty_response(msg, &query, RCODE_NOERROR),
        DnsAnswer::NotImplemented => build_empty_response(msg, &query, RCODE_NOTIMP),
    })
}

/// `RCODE` used by [`build_empty_response`] for names that do not exist.
pub const RCODE_NAME_ERROR: u16 = RCODE_NXDOMAIN;

#[cfg(test)]
mod tests {
    use super::*;

    fn query_bytes(name: &str, qtype: u16, qclass: u16) -> Vec<u8> {
        let mut msg = vec![0x12, 0x34]; // id
        msg.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        for label in name.split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&qclass.to_be_bytes());
        msg
    }

    #[test]
    fn parses_question_name_type_and_class() {
        let msg = query_bytes("Example.COM", TYPE_A, CLASS_IN);
        let query = parse_query(&msg).unwrap();
        assert_eq!(query.id, 0x1234);
        assert_eq!(query.name, "example.com");
        assert_eq!(query.qtype, TYPE_A);
        assert_eq!(query.qclass, CLASS_IN);
        assert_eq!(query.question_end, msg.len());
    }

    #[test]
    fn rejects_short_and_zero_question_messages() {
        assert!(parse_query(&[]).is_none());
        assert!(parse_query(&[0u8; 11]).is_none());
        let mut msg = query_bytes("a", TYPE_A, CLASS_IN);
        msg[4] = 0;
        msg[5] = 0; // QDCOUNT = 0
        assert!(parse_query(&msg).is_none());
    }

    #[test]
    fn a_query_returns_fake_ip_answer() {
        let msg = query_bytes("example.com", TYPE_A, CLASS_IN);
        let mut table = FakeIpTable::default();
        let reply = respond(&msg, &mut table, 0.0, 60).unwrap();
        assert_eq!(&reply[0..2], &[0x12, 0x34]);
        // Flags: response with RD/RA/NOERROR.
        assert_eq!(u16::from_be_bytes([reply[2], reply[3]]), 0x8180);
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 1); // ANCOUNT
        let assigned = table.assign("example.com", 0.0);
        assert_eq!(table.lookup(assigned, 1.0), Some("example.com"));
        // RDATA is the last 4 bytes.
        let rdata = &reply[reply.len() - 4..];
        let answered = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
        assert!(crate::fakeip::is_fake_ip(answered));
        assert_eq!(answered, assigned);
    }

    #[test]
    fn aaaa_query_is_answered_empty() {
        let msg = query_bytes("example.com", TYPE_AAAA, CLASS_IN);
        let mut table = FakeIpTable::default();
        let reply = respond(&msg, &mut table, 0.0, 60).unwrap();
        assert_eq!(u16::from_be_bytes([reply[2], reply[3]]), 0x8180);
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 0); // no answers
    }

    #[test]
    fn other_types_get_notimp() {
        let msg = query_bytes("example.com", 16, CLASS_IN); // TXT
        let mut table = FakeIpTable::default();
        let reply = respond(&msg, &mut table, 0.0, 60).unwrap();
        let flags = u16::from_be_bytes([reply[2], reply[3]]);
        assert_eq!(flags & 0x000F, RCODE_NOTIMP);
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 0);
    }

    #[test]
    fn non_internet_class_is_empty() {
        let msg = query_bytes("example.com", TYPE_A, 3); // CH class
        let mut table = FakeIpTable::default();
        let reply = respond(&msg, &mut table, 0.0, 60).unwrap();
        assert_eq!(
            u16::from_be_bytes([reply[2], reply[3]]) & 0x000F,
            RCODE_NOERROR
        );
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 0);
    }

    #[test]
    fn empty_response_reuses_the_question() {
        let msg = query_bytes("example.com", TYPE_A, CLASS_IN);
        let query = parse_query(&msg).unwrap();
        let reply = build_empty_response(&msg, &query, RCODE_NAME_ERROR);
        assert_eq!(reply.len(), 12 + (query.question_end - 12));
        assert_eq!(
            u16::from_be_bytes([reply[2], reply[3]]) & 0x000F,
            RCODE_NAME_ERROR
        );
    }

    #[test]
    fn compression_pointer_names_are_followed() {
        // Question name is a pointer (0xC0 0x20) to a name stored at offset 32.
        let mut msg = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        msg.push(0xC0);
        msg.push(0x20);
        msg.extend_from_slice(&TYPE_A.to_be_bytes());
        msg.extend_from_slice(&CLASS_IN.to_be_bytes());
        while msg.len() < 32 {
            msg.push(0);
        }
        assert_eq!(msg.len(), 32);
        msg.push(7);
        msg.extend_from_slice(b"example");
        msg.push(3);
        msg.extend_from_slice(b"com");
        msg.push(0);
        let query = parse_query(&msg).unwrap();
        assert_eq!(query.name, "example.com");
        assert_eq!(query.question_end, 18);
    }
}
