//! Build a signed PLAIN tunnel-synthesis packet for a client interface.
//! Adapted from `rns-transport::tunnel`. The caller supplies entropy and sends
//! the packet on the intended connection; the hub owns validation, tunnel
//! rebinding and restoration of any retained paths.

use crate::constants::{HEADER_MINSIZE, MDU, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH};
use crate::identity::{LocalIdentity, destination_hash_from_name, identity_hash};
use crate::wire::{
    DestinationType, HeaderType, PacketContext, PacketFlags, PacketType, PacketView, TransportType,
    sha256,
};
use ed25519_dalek::{Signature, VerifyingKey};

/// Length of `public_key(64) || interface_hash(32) || random_hash(16) || signature(64)`.
/// This is the synthesis payload, excluding the packet header.
pub const TUNNEL_SYNTHESIS_LEN: usize = PUBLIC_KEY_LENGTH + 32 + 16 + SIGNATURE_LENGTH;
/// The HEADER_1 packet that carries one synthesis.
pub const TUNNEL_SYNTHESIS_PACKET_LEN: usize = HEADER_MINSIZE + TUNNEL_SYNTHESIS_LEN;

const SIGNED_LEN: usize = TUNNEL_SYNTHESIS_LEN - SIGNATURE_LENGTH;
const NAME: &str = "rnstransport.tunnel.synthesize";
const EXT_IMPLEMENTATION: u8 = 0xfd;
const EXT_VERSION: u8 = 0xfc;
const EXT_TRANSPORT: u8 = 0x01;
const EXT_DESTINATION_COST: u8 = 0xfb;
const EXT_PR_COST: u8 = 0xfa;
const FLAGS: PacketFlags = PacketFlags {
    header_type: HeaderType::Header1,
    context_flag: false,
    transport_type: TransportType::Broadcast,
    destination_type: DestinationType::Plain,
    packet_type: PacketType::Data,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TunnelError {
    /// `out` is shorter than [`TUNNEL_SYNTHESIS_PACKET_LEN`].
    OutputTooSmall,
    InvalidSynthesis,
    InvalidSignature,
}

/// SHA-256 of a caller-supplied interface identifier's UTF-8 bytes.
/// Pass the same stable full identifier on reconnect, such as
/// `TCPInterface[name/host:port]`; this helper does not format addresses.
pub fn interface_hash(name: &str) -> [u8; 32] {
    sha256(name.as_bytes())
}

/// Write a synthesis packet into `out` and return its length; this does not send it.
/// Use fresh cryptographic `random_hash` bytes for each connection so duplicate
/// suppression at the hub does not mistake a reconnect for a repeated packet.
// Out of line so the signing scratch never joins a caller's stack frame.
#[inline(never)]
pub fn build_tunnel_synthesis_packet(
    identity: &LocalIdentity,
    interface_hash: &[u8; 32],
    random_hash: &[u8; 16],
    out: &mut [u8],
) -> Result<usize, TunnelError> {
    build_synthesis(identity, interface_hash, random_hash, &[], out)
}

/// Emit the signed Reticulum 1.6.1 client extension in canonical map order.
pub fn build_extended_synthesis(
    identity: &LocalIdentity,
    interface_hash: &[u8; 32],
    random_hash: &[u8; 16],
    destination_cost_fp: u16,
    pr_cost_fp: u16,
    out: &mut [u8],
) -> Result<usize, TunnelError> {
    const IMPL: &[u8] = b"rsRNSLite";
    const VERSION: &[u8] = env!("CARGO_PKG_VERSION").as_bytes();
    const _: () = assert!(VERSION.len() <= 31);
    let mut ext = [0u8; 31 + IMPL.len() + VERSION.len()];
    let mut offset = 0;
    let mut put = |data: &[u8]| {
        ext[offset..offset + data.len()].copy_from_slice(data);
        offset += data.len();
    };
    put(&[0x85, 0xcc, EXT_IMPLEMENTATION, 0xa0 | IMPL.len() as u8]);
    put(IMPL);
    put(&[0xcc, EXT_VERSION, 0xa0 | VERSION.len() as u8]);
    put(VERSION);
    put(&[EXT_TRANSPORT, 0xc2]);
    for (key, cost) in [
        (EXT_DESTINATION_COST, destination_cost_fp),
        (EXT_PR_COST, pr_cost_fp),
    ] {
        put(&[0xcc, key, 0xcb]);
        put(&(f64::from(crate::stamps::StampPolicy::clamp_cost_fp(cost)) / 256.0).to_be_bytes());
    }
    build_synthesis(identity, interface_hash, random_hash, &ext[..offset], out)
}

fn build_synthesis(
    identity: &LocalIdentity,
    interface_hash: &[u8; 32],
    random_hash: &[u8; 16],
    ext: &[u8],
    out: &mut [u8],
) -> Result<usize, TunnelError> {
    let len = TUNNEL_SYNTHESIS_PACKET_LEN + ext.len();
    let out = out.get_mut(..len).ok_or(TunnelError::OutputTooSmall)?;
    let (header, synthesis) = out.split_at_mut(HEADER_MINSIZE);
    header[0] = FLAGS.pack();
    header[1] = 0;
    header[2..HEADER_MINSIZE - 1].copy_from_slice(&destination_hash_from_name(NAME, None));
    header[HEADER_MINSIZE - 1] = PacketContext::None.to_byte();

    let mut signed = [0u8; MDU - SIGNATURE_LENGTH];
    signed[..PUBLIC_KEY_LENGTH].copy_from_slice(identity.public_key());
    signed[PUBLIC_KEY_LENGTH..PUBLIC_KEY_LENGTH + 32].copy_from_slice(interface_hash);
    signed[PUBLIC_KEY_LENGTH + 32..SIGNED_LEN].copy_from_slice(random_hash);
    signed[SIGNED_LEN..SIGNED_LEN + ext.len()].copy_from_slice(ext);
    synthesis[..SIGNED_LEN].copy_from_slice(&signed[..SIGNED_LEN]);
    synthesis[SIGNED_LEN..TUNNEL_SYNTHESIS_LEN]
        .copy_from_slice(&identity.sign(&signed[..SIGNED_LEN + ext.len()]));
    synthesis[TUNNEL_SYNTHESIS_LEN..].copy_from_slice(ext);
    Ok(len)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TunnelPeer {
    pub identity: [u8; 16],
    pub transport: bool,
    pub costs: Option<[u16; 2]>,
}

/// Inspect a TCP client's one-hop synthesis reply. `Ok(None)` is another
/// packet. Authenticate the extension and identity before publishing facts.
pub fn parse_synthesis(raw: &[u8]) -> Result<Option<TunnelPeer>, TunnelError> {
    let Ok(view) = PacketView::parse(raw) else {
        return Ok(None);
    };
    if view.header.destination_hash != destination_hash_from_name(NAME, None) {
        return Ok(None);
    }
    let data = view.payload;
    if view.header.flags != FLAGS
        || view.header.hops != 0
        || view.header.context != PacketContext::None
        || !(TUNNEL_SYNTHESIS_LEN..=MDU).contains(&data.len())
    {
        return Err(TunnelError::InvalidSynthesis);
    }
    let public = data[..PUBLIC_KEY_LENGTH].try_into().unwrap();
    let key = VerifyingKey::from_bytes(data[32..64].try_into().unwrap())
        .map_err(|_| TunnelError::InvalidSignature)?;
    let signature =
        Signature::from_bytes(data[SIGNED_LEN..TUNNEL_SYNTHESIS_LEN].try_into().unwrap());
    let ext = &data[TUNNEL_SYNTHESIS_LEN..];
    let mut signed = [0u8; MDU - SIGNATURE_LENGTH];
    signed[..SIGNED_LEN].copy_from_slice(&data[..SIGNED_LEN]);
    signed[SIGNED_LEN..SIGNED_LEN + ext.len()].copy_from_slice(ext);
    key.verify_strict(&signed[..SIGNED_LEN + ext.len()], &signature)
        .map_err(|_| TunnelError::InvalidSignature)?;
    let (transport, costs) = if ext.is_empty() {
        (false, None)
    } else {
        let (transport, costs) = decode_ext(ext).ok_or(TunnelError::InvalidSynthesis)?;
        (transport, Some(costs))
    };
    Ok(Some(TunnelPeer {
        identity: identity_hash(public),
        transport,
        costs,
    }))
}

// Constrained reader for the five fields emitted by both upstream and the
// trusted builder. Keep the accepted numeric encodings independent of order.
fn decode_ext(mut data: &[u8]) -> Option<(bool, [u16; 2])> {
    if take(&mut data, 1)? != [0x85] {
        return None;
    }
    let mut seen = 0u8;
    let mut transport = false;
    let mut costs = [0; 2];
    for _ in 0..5 {
        let key = number(&mut data)?;
        let field = match key {
            253.0 => 0,
            252.0 => 1,
            1.0 => 2,
            251.0 => 3,
            250.0 => 4,
            _ => return None,
        };
        if seen & (1 << field) != 0 {
            return None;
        }
        seen |= 1 << field;
        match field {
            0 | 1 => {
                let code = take(&mut data, 1)?[0];
                let length = match code {
                    0xa0..=0xbf => usize::from(code & 31),
                    0xd9 => usize::from(take(&mut data, 1)?[0]),
                    _ => return None,
                };
                let text = core::str::from_utf8(take(&mut data, length)?).ok()?;
                if text.is_empty()
                    || (field == 1 && text.split('.').any(|part| part.parse::<u64>().is_err()))
                {
                    return None;
                }
            }
            2 => {
                transport = match take(&mut data, 1)?[0] {
                    0xc2 => false,
                    0xc3 => true,
                    _ => return None,
                }
            }
            _ => {
                let value = number(&mut data)?;
                if !value.is_finite() {
                    return None;
                }
                costs[field - 3] = (value.clamp(0.0, 100.0) * 256.0 + 0.5) as u16;
            }
        }
    }
    data.is_empty().then_some((transport, costs))
}

fn take<'a>(data: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, tail) = data.split_at_checked(len)?;
    *data = tail;
    Some(head)
}

fn number(data: &mut &[u8]) -> Option<f64> {
    let code = take(data, 1)?[0];
    Some(match code {
        0x00..=0x7f => f64::from(code),
        0xe0..=0xff => f64::from(code as i8),
        0xca => f64::from(f32::from_be_bytes(take(data, 4)?.try_into().ok()?)),
        0xcb => f64::from_be_bytes(take(data, 8)?.try_into().ok()?),
        0xcc => f64::from(take(data, 1)?[0]),
        0xcd => f64::from(u16::from_be_bytes(take(data, 2)?.try_into().ok()?)),
        0xce => f64::from(u32::from_be_bytes(take(data, 4)?.try_into().ok()?)),
        0xcf => u64::from_be_bytes(take(data, 8)?.try_into().ok()?) as f64,
        0xd0 => f64::from(take(data, 1)?[0] as i8),
        0xd1 => f64::from(i16::from_be_bytes(take(data, 2)?.try_into().ok()?)),
        0xd2 => f64::from(i32::from_be_bytes(take(data, 4)?.try_into().ok()?)),
        0xd3 => i64::from_be_bytes(take(data, 8)?.try_into().ok()?) as f64,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::PacketView;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    const NAME: &str = "TCPInterface[Uplink/127.0.0.1:4242]";

    fn build(identity: &LocalIdentity, random_hash: [u8; 16]) -> [u8; TUNNEL_SYNTHESIS_PACKET_LEN] {
        let mut out = [0u8; TUNNEL_SYNTHESIS_PACKET_LEN];
        let len =
            build_tunnel_synthesis_packet(identity, &interface_hash(NAME), &random_hash, &mut out)
                .unwrap();
        assert_eq!(len, TUNNEL_SYNTHESIS_PACKET_LEN);
        out
    }

    #[test]
    fn synthesis_is_a_signed_176_byte_plain_packet() {
        let identity = LocalIdentity::from_private_key(&[0x21; 64]);
        let packet = build(&identity, [0xA5; 16]);
        let view = PacketView::parse(&packet).unwrap();
        assert_eq!(TUNNEL_SYNTHESIS_LEN, 176);
        assert_eq!(view.payload.len(), TUNNEL_SYNTHESIS_LEN);
        assert_eq!(
            view.header.flags,
            PacketFlags {
                header_type: HeaderType::Header1,
                context_flag: false,
                transport_type: TransportType::Broadcast,
                destination_type: DestinationType::Plain,
                packet_type: PacketType::Data,
            }
        );
        assert_eq!(view.header.hops, 0);
        assert_eq!(view.header.context, PacketContext::None);
        assert_eq!(
            view.header.destination_hash,
            destination_hash_from_name("rnstransport.tunnel.synthesize", None)
        );
        assert_eq!(&view.payload[..64], identity.public_key());
        assert_eq!(view.payload[64..96], interface_hash(NAME));
        assert_eq!(view.payload[96..112], [0xA5; 16]);

        let key =
            VerifyingKey::from_bytes(identity.public_key()[32..].try_into().unwrap()).unwrap();
        let signature = Signature::from_bytes(view.payload[112..].try_into().unwrap());
        assert!(key.verify(&view.payload[..112], &signature).is_ok());
    }

    #[test]
    fn each_connection_gets_a_distinct_packet() {
        let identity = LocalIdentity::from_private_key(&[0x22; 64]);
        assert_eq!(build(&identity, [1; 16]), build(&identity, [1; 16]));
        assert_ne!(
            crate::wire::packet_hash(&build(&identity, [1; 16]), HeaderType::Header1),
            crate::wire::packet_hash(&build(&identity, [2; 16]), HeaderType::Header1)
        );
    }

    #[test]
    fn a_short_buffer_is_refused_untouched() {
        let identity = LocalIdentity::from_private_key(&[0x23; 64]);
        let mut out = [0x5A; TUNNEL_SYNTHESIS_PACKET_LEN - 1];
        assert_eq!(
            build_tunnel_synthesis_packet(&identity, &[0; 32], &[0; 16], &mut out),
            Err(TunnelError::OutputTooSmall)
        );
        assert!(out.iter().all(|&byte| byte == 0x5A));

        let mut larger = [0x5A; TUNNEL_SYNTHESIS_PACKET_LEN + 8];
        assert_eq!(
            build_tunnel_synthesis_packet(&identity, &[0; 32], &[0; 16], &mut larger),
            Ok(TUNNEL_SYNTHESIS_PACKET_LEN)
        );
        assert!(
            larger[TUNNEL_SYNTHESIS_PACKET_LEN..]
                .iter()
                .all(|&byte| byte == 0x5A)
        );
    }
}
