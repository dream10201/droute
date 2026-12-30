use anyhow::{Result, ensure};
use bytes::{Bytes, BytesMut};
use domain::base::{
    Header, HeaderSection, Message, ParsedRecord, RecordSection,
    iana::{Opcode, Rcode, Rtype},
    opt::{Opt, OptRecord},
};
use tokio::net::TcpStream;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

pub type Stream = Framed<TcpStream, LengthDelimitedCodec>;

pub fn framed(tcp: TcpStream) -> Stream {
    let codec = LengthDelimitedCodec::builder()
        .length_field_type::<u16>()
        .new_codec();
    Framed::with_capacity(tcp, codec, 1024)
}

pub struct Query {
    pub data: Bytes,
    pub id: u16,
    pub udp_limit: usize,
    pub cacheable: bool,
    pub question_end: usize,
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
        let counts = msg.header_counts();
        let mut questions = msg.question();
        let Some(Ok(question)) = questions.next() else {
            return Err(error(Rcode::FORMERR));
        };
        if counts.qdcount() != 1 || data[12] >= 0xc0 || question.qname().is_compressed() {
            return Err(error(Rcode::FORMERR));
        }
        let question_end = questions.pos();
        let no_records = counts.ancount() == 0 && counts.nscount() == 0 && counts.arcount() == 0;
        let opt = if no_records && question_end == data.len() {
            None
        } else {
            let answer = questions.answer().map_err(|_| error(Rcode::FORMERR))?;
            records(answer, data.len(), |_, _| {}).map_err(|_| error(Rcode::FORMERR))?
        };
        if matches!(question.qtype(), Rtype::AXFR | Rtype::IXFR) {
            return Err(Some(reply(
                &data[..question_end],
                header.id(),
                Rcode::REFUSED,
                false,
            )));
        }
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

pub fn reply(question: &[u8], id: u16, code: Rcode, truncated: bool) -> Bytes {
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

fn records<'a>(
    mut section: RecordSection<'a, [u8]>,
    len: usize,
    mut visit: impl FnMut(&ParsedRecord<'a, [u8]>, usize),
) -> Result<Option<OptRecord<&'a [u8]>>> {
    let mut opt = None;
    loop {
        while let Some(record) = section.next() {
            let record = record?;
            if record.rtype() == Rtype::OPT {
                ensure!(
                    opt.is_none() && record.owner().is_root() && section.next_section()?.is_none(),
                    "invalid OPT record"
                );
                opt = record.into_record::<Opt<_>>()?.map(OptRecord::from);
            } else {
                let offset = section.pos() - usize::from(record.rdlen()) - 6;
                visit(&record, offset);
            }
        }
        let Some(next) = section.next_section()? else {
            break;
        };
        section = next;
    }
    ensure!(section.pos() == len, "trailing DNS data");
    Ok(opt)
}

pub fn matches(query: &[u8], data: &[u8]) -> bool {
    let (Ok(request), Ok(answer)) = (Message::from_slice(query), Message::from_slice(data)) else {
        return false;
    };
    matches!(data.get(12), Some(0..=63))
        && answer.header().opcode() == Opcode::QUERY
        && answer.is_answer(request)
}

pub fn validate(query: &[u8], data: &[u8]) -> Result<()> {
    ensure!(matches(query, data), "mismatched DNS response");
    validate_records(data)
}

pub fn validate_records(data: &[u8]) -> Result<()> {
    records(Message::from_slice(data)?.answer()?, data.len(), |_, _| {})?;
    Ok(())
}

pub fn set_id(data: &mut [u8], id: u16) {
    Header::for_message_slice_mut(data).set_id(id);
}

pub struct Ttls {
    offsets: Box<[u16]>,
    pub cache_ttl: u32,
}

impl Ttls {
    pub fn read(data: &[u8]) -> Result<Self> {
        let msg = Message::from_slice(data)?;
        ensure!(data.len() <= u16::MAX.into(), "oversized DNS message");
        let mut minimum = u32::MAX;
        let mut cacheable = !msg.header().tc()
            && msg.header().rcode() == Rcode::NOERROR
            && msg.header_counts().ancount() > 0;
        let mut offsets = Vec::new();
        let opt = records(msg.answer()?, data.len(), |record, offset| {
            let ttl = record.ttl().as_secs();
            if matches!(record.rtype(), Rtype::TKEY | Rtype::TSIG | Rtype::SIG)
                || ttl > i32::MAX as u32
            {
                cacheable = false;
            }
            if record.rtype() != Rtype::TSIG {
                minimum = minimum.min(ttl);
                offsets.push(offset as u16);
            }
        })?;
        if opt.is_some_and(|o| {
            o.version() != 0 || !o.opt().is_empty() || o.rcode(msg.header()).to_int() != 0
        }) {
            cacheable = false;
        }
        Ok(Self {
            offsets: offsets.into_boxed_slice(),
            cache_ttl: if cacheable { minimum } else { 0 },
        })
    }

    pub fn size(&self) -> usize {
        size_of_val(&*self.offsets)
    }

    pub fn subtract(&self, data: &mut [u8], age: u32) {
        for &offset in &self.offsets {
            let start = usize::from(offset);
            let field = &mut data[start..start + 4];
            let ttl = u32::from_be_bytes(field[..].try_into().unwrap());
            field.copy_from_slice(&ttl.saturating_sub(age).to_be_bytes());
        }
    }
}

pub fn subtract_age(data: &mut [u8], age: u32) -> Result<()> {
    Ttls::read(data)?.subtract(data, age);
    Ok(())
}
