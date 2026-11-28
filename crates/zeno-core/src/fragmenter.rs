use crate::error::{Result, ZenoError};
use crate::strategy::{SplitPosition, Strategy};
use crate::tls::parse_client_hello;

/// A single TCP payload fragment produced from a TLS ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment {
    /// Raw bytes of this fragment.
    pub data: Vec<u8>,
    /// Byte offset of this fragment within the original payload.
    pub seq_offset: usize,
    /// Logical index of the fragment (0 = first part of ClientHello, 1 = second part).
    pub order: usize,
}

/// Split `data` into fragments according to `strategy`.
///
/// The returned vector is ordered in the **send order** (reversed if `strategy.reverse_frag` is true).
/// Reassembling fragments sorted by `seq_offset` always yields the exact original `data`.
pub fn fragment_hello(data: &[u8], strategy: &Strategy) -> Result<Vec<Fragment>> {
    if data.is_empty() {
        return Err(ZenoError::Strategy("Cannot fragment empty payload".into()));
    }

    let split_at = match strategy.split_position {
        SplitPosition::Offset(pos) => pos,
        SplitPosition::MidSni => {
            if let Ok(hello) = parse_client_hello(data) {
                if let Some((start, end)) = hello.sni_range {
                    start + (end - start) / 2
                } else {
                    data.len() / 2
                }
            } else {
                data.len() / 2
            }
        }
    };

    // Clamp split point: if 0 or >= data.len(), return a single fragment
    if split_at == 0 || split_at >= data.len() {
        return Ok(vec![Fragment {
            data: data.to_vec(),
            seq_offset: 0,
            order: 0,
        }]);
    }

    let (first, second) = data.split_at(split_at);
    let mut fragments = vec![
        Fragment {
            data: first.to_vec(),
            seq_offset: 0,
            order: 0,
        },
        Fragment {
            data: second.to_vec(),
            seq_offset: split_at,
            order: 1,
        },
    ];

    if strategy.reverse_frag {
        fragments.reverse();
    }

    Ok(fragments)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strategy::Strategy;
    use proptest::prelude::*;

    #[test]
    fn reverse_frag_orders_second_first() {
        let data = b"1234567890".to_vec();
        let strategy = Strategy::default(); // Offset(2), reverse_frag: true
        let frags = fragment_hello(&data, &strategy).unwrap();
        assert_eq!(frags.len(), 2);
        assert_eq!(frags[0].seq_offset, 2);
        assert_eq!(frags[0].data, b"34567890");
        assert_eq!(frags[1].seq_offset, 0);
        assert_eq!(frags[1].data, b"12");
    }

    #[test]
    fn split_at_zero_or_len_returns_single() {
        let data = b"hello".to_vec();
        let mut strategy = Strategy {
            split_position: SplitPosition::Offset(0),
            ..Default::default()
        };
        let f0 = fragment_hello(&data, &strategy).unwrap();
        assert_eq!(f0.len(), 1);
        assert_eq!(f0[0].data, data);

        strategy.split_position = SplitPosition::Offset(data.len());
        let fl = fragment_hello(&data, &strategy).unwrap();
        assert_eq!(fl.len(), 1);
        assert_eq!(fl[0].data, data);
    }

    proptest! {
        #[test]
        fn reassembled_fragments_equal_original(
            data in proptest::collection::vec(any::<u8>(), 1..1500),
            offset in 0usize..2000,
            reverse in any::<bool>(),
        ) {
            let strategy = Strategy {
                split_position: SplitPosition::Offset(offset),
                reverse_frag: reverse,
                ..Strategy::default()
            };
            let mut frags = fragment_hello(&data, &strategy).unwrap();
            frags.sort_by_key(|f| f.seq_offset);
            let reassembled: Vec<u8> = frags.into_iter().flat_map(|f| f.data).collect();
            prop_assert_eq!(reassembled, data);
        }
    }
}
