use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use zeno_core::fragmenter::fragment_hello;
use zeno_core::health::build_probe_client_hello;
use zeno_core::strategy::Strategy;
use zeno_core::tls::{build_decoy_hello, parse_client_hello};

/// Integration test with a local mock middlebox:
/// - The middlebox inspects the first ClientHello it sees on a connection.
/// - If SNI is "blocked.example.com", it drops/resets the connection.
/// - If SNI is "www.google.com" (the decoy), it allows the connection to the origin server.
/// - The origin server ignores the decoy (simulating bad checksum / expired TTL) and reassembles
///   the fragmented real ClientHello, replying with a TLS ServerHello-like banner.
#[test]
fn mock_middlebox_bypasses_sni_filter() {
    // 1. Origin server: expects fragmented real ClientHello for blocked.example.com
    let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();

    let origin_handle = thread::spawn(move || {
        let (mut sock, _) = origin_listener.accept().unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        // Read fragments until we can parse the real ClientHello
        loop {
            let n = sock.read(&mut tmp).unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Ok(ch) = parse_client_hello(&buf) {
                assert_eq!(ch.sni.as_deref(), Some("blocked.example.com"));
                sock.write_all(b"SERVER_HELLO_OK").unwrap();
                break;
            }
        }
    });

    // 2. Mock middlebox: reads first packet; if it parses with blocked SNI -> reset,
    //    if it has decoy SNI -> allow subsequent fragments through to origin.
    let mb_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mb_addr = mb_listener.local_addr().unwrap();

    let mb_handle = thread::spawn(move || {
        let (mut client, _) = mb_listener.accept().unwrap();
        let mut first_pkt = [0u8; 1024];
        let n = client.read(&mut first_pkt).unwrap();
        let first_slice = &first_pkt[..n];

        if let Ok(ch) = parse_client_hello(first_slice)
            && ch.sni.as_deref() == Some("blocked.example.com")
        {
            // Simulate TCP RST / close
            return;
        }

        // Decoy passed! Forward remaining fragments (excluding decoy, which expired before origin)
        let mut origin = TcpStream::connect(origin_addr).unwrap();
        let mut origin_clone = origin.try_clone().unwrap();
        let mut client_clone = client.try_clone().unwrap();

        let c2o = thread::spawn(move || {
            let mut rest = [0u8; 2048];
            while let Ok(m) = client_clone.read(&mut rest) {
                if m == 0 || origin_clone.write_all(&rest[..m]).is_err() {
                    break;
                }
            }
        });

        let mut reply = [0u8; 64];
        if let Ok(r) = origin.read(&mut reply)
            && r > 0
        {
            let _ = client.write_all(&reply[..r]);
        }
        let _ = client.shutdown(std::net::Shutdown::Both);
        let _ = c2o.join();
    });

    // 3. Client sends decoy first, then fragments of real ClientHello
    let real_hello = build_probe_client_hello("blocked.example.com");
    let parsed_real = parse_client_hello(&real_hello).unwrap();
    let strategy = Strategy::default();
    let decoy = build_decoy_hello(&parsed_real, &strategy.decoy_sni).unwrap();

    // Fragment in send order, then reassemble in seq_offset order on wire (TCP delivers in-order to app)
    let mut frags = fragment_hello(&real_hello, &strategy).unwrap();
    frags.sort_by_key(|f| f.seq_offset);

    let mut conn = TcpStream::connect(mb_addr).unwrap();
    conn.write_all(&decoy).unwrap();
    thread::sleep(std::time::Duration::from_millis(20));
    for frag in frags {
        conn.write_all(&frag.data).unwrap();
    }

    let mut resp = [0u8; 64];
    let n = conn.read(&mut resp).unwrap();
    assert_eq!(&resp[..n], b"SERVER_HELLO_OK");

    mb_handle.join().unwrap();
    origin_handle.join().unwrap();
}
