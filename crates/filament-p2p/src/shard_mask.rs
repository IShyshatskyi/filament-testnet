//! The set of chains a peer wants to hear about, as it travels in the handshake.
//!
//! 512 bytes, bit `i` = byte `i / 8`, bit `i % 8`. Bit 0 is the beacon chain; shard `id` is bit `id + 1`.

pub const SHARD_MASK_LEN: usize = 512;
/// Highest shard id the mask can hold.
pub const MAX_SHARD_ID: u16 = (SHARD_MASK_LEN * 8 - 2) as u16;

pub type ShardMask = [u8; SHARD_MASK_LEN];

/// The mask for `shard_ids`, plus the beacon chain when `beacon` is set. Ids above [`MAX_SHARD_ID`] are left out.
pub fn shard_mask(shard_ids: impl IntoIterator<Item = u16>, beacon: bool) -> ShardMask {
    let mut mask = [0u8; SHARD_MASK_LEN];
    mask[0] = beacon as u8;
    for id in shard_ids.into_iter().filter(|id| *id <= MAX_SHARD_ID) {
        let bit = id as usize + 1;
        mask[bit / 8] |= 1 << (bit % 8);
    }
    mask
}

pub fn mask_has_shard(mask: &ShardMask, shard_id: u16) -> bool {
    let bit = shard_id as usize + 1;
    shard_id <= MAX_SHARD_ID && mask[bit / 8] >> (bit % 8) & 1 == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacon_is_bit_0_and_shard_n_is_bit_n_plus_1() {
        let m = shard_mask([0, 7, MAX_SHARD_ID, u16::MAX], false);
        assert_eq!((m[0], m[1], m[511]), (0b10, 1, 0x80));
        assert_eq!(m.iter().map(|b| b.count_ones()).sum::<u32>(), 3, "an id past the end is left out");
        assert!(mask_has_shard(&m, 7) && !mask_has_shard(&m, 8) && !mask_has_shard(&m, u16::MAX));
        assert_eq!(shard_mask([], true)[0], 1);
    }
}
