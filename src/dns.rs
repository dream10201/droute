use anyhow::{Result, ensure};
use bytes::{Bytes, BytesMut};
use domain::base::{
    Header, HeaderSection, Message,
    iana::{Opcode, Rcode, Rtype},
};
use tokio::net::TcpStream;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

pub type Stream = Framed<TcpStream, LengthDelimitedCodec>;

pub fn framed(tcp: TcpStream) -> Stream {
    LengthDelimitedCodec::builder()
        .length_field_type::<u16>()
        .new_framed(tcp)
}

pub struct Query {
    pub data: Bytes,
    pub id: u16,
    pub udp_limit: usize,
    pub cacheable: bool,
    question_end: usize,
}

impl Query {
    pub fn parse(data: BytesMut) -> Result<Self, Option<Bytes>> {
        let msg = Message::from_slice(&data).map_err(|_| None)?;
        let header = msg.header();
        if header.qr() {
            return Err(None);
        }
        let error = |code| Some(reply(&data[..12], header.id(), code, false));
        if header.opcode() != Opcode::QUERY {
            return Err(error(Rcode::NOTIMP));
        }
        let question = msg.sole_question().map_err(|_| error(Rcode::FORMERR))?;
        if question.qname().is_compressed() || !complete(msg) {
            return Err(error(Rcode::FORMERR));
        }
        let question_end = msg.answer().map_err(|_| error(Rcode::FORMERR))?.pos();
        if matches!(question.qtype(), Rtype::AXFR | Rtype::IXFR) {
            return Err(Some(reply(
                &data[..question_end],
                header.id(),
                Rcode::REFUSED,
                false,
            )));
        }
        let counts = msg.header_counts();
        let opt = msg.opt();
        let cacheable = !header.tc()
            && !matches!(question.qtype(), Rtype::TKEY | Rtype::TSIG)
            && counts.ancount() == 0
            && counts.nscount() == 0
            && match counts.arcount() {
                0 => true,
                1 => opt
                    .as_ref()
                    .is_some_and(|o| o.version() == 0 && o.opt().is_empty()),
                _ => false,
            };
        let udp_limit = opt.map_or(512, |opt| opt.udp_payload_size().clamp(512, 4096)) as usize;
        Ok(Self {
            id: header.id(),
            question_end,
            udp_limit,
            cacheable,
            data: data.freeze(),
        })
    }

    pub fn reply(&self, code: Rcode, truncated: bool) -> Bytes {
        reply(&self.data[..self.question_end], self.id, code, truncated)
    }
}

fn reply(question: &[u8], id: u16, code: Rcode, truncated: bool) -> Bytes {
    let mut data = BytesMut::from(question);
    let section = HeaderSection::for_message_slice_mut(&mut data);
    let header = section.header_mut();
    header.set_id(id);
    header.set_qr(true);
    header.set_tc(truncated);
    header.set_aa(false);
    header.set_ra(true);
    header.set_ad(false);
    header.set_z(false);
    header.set_rcode(code);
    let counts = section.counts_mut();
    counts.set_qdcount(u16::from(question.len() > 12));
    counts.set_ancount(0);
    counts.set_nscount(0);
    counts.set_arcount(0);
    data.freeze()
}

fn complete(msg: &Message<[u8]>) -> bool {
    let Ok(mut section) = msg.additional() else {
        return false;
    };
    section.all(|record| record.is_ok()) && section.pos() == msg.as_slice().len()
}

pub fn matches(query: &[u8], data: &[u8]) -> bool {
    let Ok(answer) = Message::from_slice(data) else {
        return false;
    };
    answer.header().opcode() == Opcode::QUERY
        && answer.is_answer(Message::from_slice(query).unwrap())
}

pub fn validate(query: &[u8], data: &[u8]) -> Result<()> {
    ensure!(
        matches(query, data) && complete(Message::from_slice(data)?),
        "invalid DNS response"
    );
    Ok(())
}

pub fn set_id(data: &mut [u8], id: u16) {
    Header::for_message_slice_mut(data).set_id(id);
}

pub fn subtract_age(data: &mut [u8], age: u32) -> Result<()> {
    let msg = Message::from_slice(data)?;
    let mut section = msg.answer()?;
    let mut updates = Vec::new();
    loop {
        while let Some(record) = section.next() {
            let record = record?;
            if !matches!(record.rtype(), Rtype::OPT | Rtype::TSIG) {
                let offset = section.pos() - usize::from(record.rdlen()) - 6;
                updates.push((offset, record.ttl().as_secs().saturating_sub(age)));
            }
        }
        let Some(next) = section.next_section()? else {
            break;
        };
        section = next;
    }
    for (offset, ttl) in updates {
        data[offset..offset + 4].copy_from_slice(&ttl.to_be_bytes());
    }
    Ok(())
}
