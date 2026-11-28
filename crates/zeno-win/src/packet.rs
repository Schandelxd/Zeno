use crate::error::{Result, WinError};

/// Parsed IPv4 or IPv6 header info.
#[derive(Debug, Clone, Copy)]
pub struct IpInfo {
    pub is_ipv6: bool,
    pub header_len: usize,
    pub total_len: usize,
    pub ttl: u8,
    pub protocol: u8,
}

/// Parsed TCP header slice info.
#[derive(Debug, Clone, Copy)]
pub struct TcpInfo {
    pub header_len: usize,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
}

/// Parse IPv4 or IPv6 header bounds without panicking.
pub fn parse_ip(packet: &[u8]) -> Result<IpInfo> {
    if packet.is_empty() {
        return Err(WinError::Packet("Empty packet".into()));
    }
    let version = packet[0] >> 4;
    if version == 4 {
        if packet.len() < 20 {
            return Err(WinError::Packet("Packet shorter than IPv4 header".into()));
        }
        let ihl = ((packet[0] & 0x0F) as usize) * 4;
        if ihl < 20 || ihl > packet.len() {
            return Err(WinError::Packet("Invalid IPv4 header length".into()));
        }
        let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        if total_len < ihl || total_len > packet.len() {
            return Err(WinError::Packet("Invalid IPv4 total length".into()));
        }
        Ok(IpInfo {
            is_ipv6: false,
            header_len: ihl,
            total_len,
            ttl: packet[8],
            protocol: packet[9],
        })
    } else if version == 6 {
        if packet.len() < 40 {
            return Err(WinError::Packet("Packet shorter than IPv6 header".into()));
        }
        let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
        let total_len = 40 + payload_len;
        if total_len > packet.len() {
            return Err(WinError::Packet("Invalid IPv6 payload length".into()));
        }
        Ok(IpInfo {
            is_ipv6: true,
            header_len: 40,
            total_len,
            ttl: packet[7],
            protocol: packet[6],
        })
    } else {
        Err(WinError::Packet(format!(
            "Unsupported IP version: {version}"
        )))
    }
}

/// Parse TCP header bounds starting at `tcp_offset`.
pub fn parse_tcp(packet: &[u8], tcp_offset: usize) -> Result<TcpInfo> {
    if packet.len() < tcp_offset + 20 {
        return Err(WinError::Packet("Packet shorter than TCP header".into()));
    }
    let tcp = &packet[tcp_offset..];
    let data_offset = ((tcp[12] >> 4) as usize) * 4;
    if data_offset < 20 || tcp_offset + data_offset > packet.len() {
        return Err(WinError::Packet("Invalid TCP data offset".into()));
    }
    Ok(TcpInfo {
        header_len: data_offset,
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
    })
}

/// Extract TCP payload from an IPv4/TCP or IPv6/TCP packet.
pub fn get_tcp_payload(packet: &[u8]) -> Result<(IpInfo, TcpInfo, &[u8])> {
    let ip = parse_ip(packet)?;
    if ip.protocol != 6 {
        return Err(WinError::Packet("Not a TCP packet".into()));
    }
    let tcp = parse_tcp(packet, ip.header_len)?;
    let payload_start = ip.header_len + tcp.header_len;
    if payload_start > ip.total_len {
        return Err(WinError::Packet(
            "Payload start exceeds IP total length".into(),
        ));
    }
    Ok((ip, tcp, &packet[payload_start..ip.total_len]))
}

/// Set IPv4 TTL or IPv6 Hop Limit in-place.
pub fn set_ttl(packet: &mut [u8], ttl: u8) -> Result<()> {
    if packet.len() < 20 {
        return Err(WinError::Packet("Packet too short to set TTL".into()));
    }
    match packet[0] >> 4 {
        4 => {
            packet[8] = ttl;
            Ok(())
        }
        6 if packet.len() >= 40 => {
            packet[7] = ttl;
            Ok(())
        }
        _ => Err(WinError::Packet("Unsupported IP version for TTL".into())),
    }
}

/// Flip bits in the TCP checksum field in-place so the destination server drops it.
pub fn corrupt_tcp_checksum(packet: &mut [u8], ip_header_len: usize) -> Result<()> {
    let chk_offset = ip_header_len + 16;
    if packet.len() < chk_offset + 2 {
        return Err(WinError::Packet(
            "Packet too short to corrupt TCP checksum".into(),
        ));
    }
    packet[chk_offset] ^= 0xFF;
    packet[chk_offset + 1] ^= 0xFF;
    Ok(())
}

/// Build a modified IPv4/IPv6 TCP packet carrying `fragment_payload` at `seq + seq_offset`.
pub fn build_fragment_packet(
    original: &[u8],
    ip: IpInfo,
    tcp: TcpInfo,
    fragment_payload: &[u8],
    seq_offset: u32,
) -> Result<Vec<u8>> {
    let hdr_len = ip.header_len + tcp.header_len;
    if original.len() < hdr_len {
        return Err(WinError::Packet(
            "Original packet shorter than headers".into(),
        ));
    }
    let new_total_len = hdr_len + fragment_payload.len();
    if new_total_len > u16::MAX as usize {
        return Err(WinError::Packet(
            "Fragment packet exceeds max IP length".into(),
        ));
    }

    let mut out = Vec::with_capacity(new_total_len);
    out.extend_from_slice(&original[..hdr_len]);
    out.extend_from_slice(fragment_payload);

    if ip.is_ipv6 {
        let ipv6_payload_len = (tcp.header_len + fragment_payload.len()) as u16;
        let len_bytes = ipv6_payload_len.to_be_bytes();
        out[4] = len_bytes[0];
        out[5] = len_bytes[1];
    } else {
        let len_bytes = (new_total_len as u16).to_be_bytes();
        out[2] = len_bytes[0];
        out[3] = len_bytes[1];
    }

    // Update TCP sequence number
    let new_seq = tcp.seq.wrapping_add(seq_offset).to_be_bytes();
    let seq_pos = ip.header_len + 4;
    out[seq_pos..seq_pos + 4].copy_from_slice(&new_seq);

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ipv4_tcp(payload: &[u8]) -> Vec<u8> {
        let total = (40 + payload.len()) as u16;
        let mut pkt = vec![0u8; 40 + payload.len()];
        pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[9] = 6; // TCP
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
        pkt[32] = 0x50; // data offset = 5 (20 bytes)
        pkt[40..].copy_from_slice(payload);
        pkt
    }

    fn sample_ipv6_tcp(payload: &[u8]) -> Vec<u8> {
        let tcp_and_payload = (20 + payload.len()) as u16;
        let mut pkt = vec![0u8; 60 + payload.len()];
        pkt[0] = 0x60; // IPv6
        pkt[4..6].copy_from_slice(&tcp_and_payload.to_be_bytes());
        pkt[6] = 6; // Next Header = TCP
        pkt[7] = 64; // Hop limit
        pkt[40..42].copy_from_slice(&12345u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
        pkt[44..48].copy_from_slice(&2000u32.to_be_bytes());
        pkt[52] = 0x50;
        pkt[60..].copy_from_slice(payload);
        pkt
    }

    #[test]
    fn parse_and_fragment_packet_roundtrip() {
        let pkt = sample_ipv4_tcp(b"hello world");
        let (ip, tcp, payload) = get_tcp_payload(&pkt).unwrap();
        assert_eq!(tcp.dst_port, 443);
        assert_eq!(payload, b"hello world");

        let frag = build_fragment_packet(&pkt, ip, tcp, b"world", 6).unwrap();
        let (_, frag_tcp, frag_payload) = get_tcp_payload(&frag).unwrap();
        assert_eq!(frag_tcp.seq, 1006);
        assert_eq!(frag_payload, b"world");
    }

    #[test]
    fn parse_and_fragment_ipv6_roundtrip() {
        let pkt = sample_ipv6_tcp(b"hello ipv6");
        let (ip, tcp, payload) = get_tcp_payload(&pkt).unwrap();
        assert!(ip.is_ipv6);
        assert_eq!(tcp.dst_port, 443);
        assert_eq!(payload, b"hello ipv6");

        let mut frag = build_fragment_packet(&pkt, ip, tcp, b"ipv6", 6).unwrap();
        set_ttl(&mut frag, 3).unwrap();
        assert_eq!(frag[7], 3);
        let (_, frag_tcp, frag_payload) = get_tcp_payload(&frag).unwrap();
        assert_eq!(frag_tcp.seq, 2006);
        assert_eq!(frag_payload, b"ipv6");
    }
}
