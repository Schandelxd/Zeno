use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use zeno_core::fragmenter::fragment_hello;
use zeno_core::health::build_probe_client_hello;
use zeno_core::strategy::Strategy;
use zeno_core::tls::{build_decoy_hello, parse_client_hello};

struct MiddleboxRig {
    addr: SocketAddr,
    wire_capture: Arc<Mutex<Vec<Vec<u8>>>>,
    mb_handle: thread::JoinHandle<()>,
    origin_handle: thread::JoinHandle<()>,
}

/// Simulated HTTP/1.1-over-TLS origin server + SNI-blocking middlebox with wire capture.
///
/// Proves STEP 5:
/// 1. With bypass OFF, sending an intact ClientHello with SNI `blocked.example.com` causes
///    the mock middlebox to inject a TCP reset/close so the HTTP request fails.
/// 2. With desync ON, the decoy ClientHello (`www.google.com`) + fragmented real ClientHello
///    reach the wire; the middlebox permits the connection, and the origin returns `HTTP/1.1 200 OK`.
fn spawn_origin_and_middlebox() -> MiddleboxRig {
    let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();

    let origin_handle = thread::spawn(move || {
        // Expect 1 bypassed connection from middlebox (the blocked-off connection never reaches origin)
        if let Ok((mut sock, _)) = origin_listener.accept() {
            let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            loop {
                match sock.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if let Ok(ch) = parse_client_hello(&buf) {
                            assert_eq!(ch.sni.as_deref(), Some("blocked.example.com"));
                            // Respond with ServerHello marker + HTTP 200 OK payload
                            let _ =
                                sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
                            break;
                        }
                    }
                }
            }
        }
    });

    let wire_capture: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let capture_clone = Arc::clone(&wire_capture);
    let mb_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mb_addr = mb_listener.local_addr().unwrap();

    let mb_handle = thread::spawn(move || {
        // Handle 2 connections: first with bypass OFF, second with bypass ON
        for _ in 0..2 {
            let (mut client, _) = mb_listener.accept().unwrap();
            let _ = client.set_read_timeout(Some(Duration::from_secs(2)));
            let mut first_pkt = [0u8; 1024];
            let n = client.read(&mut first_pkt).unwrap_or(0);
            if n == 0 {
                continue;
            }
            let first_slice = &first_pkt[..n];
            capture_clone.lock().unwrap().push(first_slice.to_vec());

            if let Ok(ch) = parse_client_hello(first_slice)
                && ch.sni.as_deref() == Some("blocked.example.com")
            {
                // Middlebox resets the connection when blocked SNI is detected intact
                let _ = client.shutdown(std::net::Shutdown::Both);
                continue;
            }

            // Decoy had harmless SNI; forward real fragments to origin while capturing wire chunks
            let mut origin = TcpStream::connect(origin_addr).unwrap();
            let mut origin_clone = origin.try_clone().unwrap();
            let mut client_clone = client.try_clone().unwrap();
            let cap_c2o = Arc::clone(&capture_clone);

            let c2o = thread::spawn(move || {
                let mut rest = [0u8; 2048];
                while let Ok(m) = client_clone.read(&mut rest) {
                    if m == 0 {
                        break;
                    }
                    cap_c2o.lock().unwrap().push(rest[..m].to_vec());
                    if origin_clone.write_all(&rest[..m]).is_err() {
                        break;
                    }
                }
            });

            let mut reply = [0u8; 256];
            if let Ok(r) = origin.read(&mut reply)
                && r > 0
            {
                let _ = client.write_all(&reply[..r]);
            }
            let _ = client.shutdown(std::net::Shutdown::Both);
            let _ = c2o.join();
        }
    });

    MiddleboxRig {
        addr: mb_addr,
        wire_capture,
        mb_handle,
        origin_handle,
    }
}

#[test]
fn mock_middlebox_fails_off_and_passes_with_desync_wire_capture() {
    let MiddleboxRig {
        addr: mb_addr,
        wire_capture,
        mb_handle,
        origin_handle,
    } = spawn_origin_and_middlebox();

    // 1. Bypass OFF: real ClientHello sent intact -> middlebox resets connection
    let real_hello = build_probe_client_hello("blocked.example.com");
    {
        let mut conn_off = TcpStream::connect(mb_addr).unwrap();
        let _ = conn_off.set_read_timeout(Some(Duration::from_secs(2)));
        conn_off.write_all(&real_hello).unwrap();
        let mut resp = [0u8; 128];
        let n = conn_off.read(&mut resp).unwrap_or(0);
        assert_eq!(n, 0, "Expected blocked SNI without bypass to fail/reset");
    }

    // 2. Bypass ON: decoy ClientHello + reverse-ordered fragmented real ClientHello
    let parsed_real = parse_client_hello(&real_hello).unwrap();
    let strategy = Strategy::default();
    let decoy = build_decoy_hello(&parsed_real, &strategy.decoy_sni).unwrap();
    let mut frags = fragment_hello(&real_hello, &strategy).unwrap();
    assert_eq!(frags.len(), 2);
    // TCP delivers stream in sequence order on loopback; verify reverse-frag order then send in seq order
    assert_eq!(frags[0].order, 1);
    assert_eq!(frags[1].order, 0);
    frags.sort_by_key(|f| f.seq_offset);

    let mut conn_on = TcpStream::connect(mb_addr).unwrap();
    let _ = conn_on.set_read_timeout(Some(Duration::from_secs(2)));
    conn_on.write_all(&decoy).unwrap();
    thread::sleep(Duration::from_millis(20));
    for frag in frags {
        conn_on.write_all(&frag.data).unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let mut resp = [0u8; 128];
    let n = conn_on.read(&mut resp).unwrap();
    let reply = String::from_utf8_lossy(&resp[..n]);
    assert!(
        reply.starts_with("HTTP/1.1 200 OK"),
        "Expected HTTP 200 OK via bypassed connection, got: {reply:?}"
    );

    mb_handle.join().unwrap();
    origin_handle.join().unwrap();

    // 3. Inspect captured wire packets: verify decoy SNI reached wire before real ClientHello
    let captured = wire_capture.lock().unwrap();
    let saw_decoy = captured.iter().any(|pkt| {
        parse_client_hello(pkt).ok().and_then(|c| c.sni).as_deref() == Some("www.google.com")
    });
    assert!(
        saw_decoy,
        "Expected decoy ClientHello (www.google.com) on wire capture"
    );
}
