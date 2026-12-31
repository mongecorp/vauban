//! rpm's native `ndb` format (`Packages.db`): a slot table pointing at checksummed blobs.
//! Layout per rpm's `lib/backend/ndb/rpmpkg.c`; little-endian throughout.

const DATABASE_MAGIC: u32 = u32::from_le_bytes(*b"RpmP");
const SLOT_MAGIC: u32 = u32::from_le_bytes(*b"Slot");
const BLOB_MAGIC: u32 = u32::from_le_bytes(*b"BlbS");
const PAGE_SIZE: usize = 4096;
const SLOT_SIZE: usize = 16;
const BLOCK_SIZE: usize = 16;
const HEADER_SLOTS: usize = 2;
const BLOB_HEADER_SIZE: usize = 16;

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let word = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes(
        word.try_into().expect("the slice is four bytes"),
    ))
}

/// The header blobs of every occupied slot, or why the slot table cannot be read.
pub fn header_blobs(database: &[u8]) -> Result<Vec<Result<Vec<u8>, String>>, String> {
    let mut blobs = Vec::new();
    let mut read = 0;
    for slot in slots(database)? {
        let blob = blob(database, slot);
        read += blob.as_ref().map_or(0, Vec::len);
        if read > database.len() {
            return Err("its packages hold more than the database does".to_owned());
        }
        blobs.push(blob);
    }
    Ok(blobs)
}

struct Slot {
    package_index: u32,
    block_offset: u32,
}

fn slots(database: &[u8]) -> Result<Vec<Slot>, &'static str> {
    if u32_at(database, 0) != Some(DATABASE_MAGIC) {
        return Err("not an ndb database");
    }
    let slot_pages = u32_at(database, 12).ok_or("truncated header")? as usize;
    let slot_count = slot_pages
        .checked_mul(PAGE_SIZE / SLOT_SIZE)
        .and_then(|count| count.checked_sub(HEADER_SLOTS))
        .ok_or("slot table size out of range")?;
    if (HEADER_SLOTS + slot_count) * SLOT_SIZE > database.len() {
        return Err("slot table runs past the file");
    }
    let mut slots = Vec::new();
    for index in 0..slot_count {
        let at = (HEADER_SLOTS + index) * SLOT_SIZE;
        if u32_at(database, at) != Some(SLOT_MAGIC) {
            return Err("slot without its magic");
        }
        let package_index = u32_at(database, at + 4).ok_or("truncated slot")?;
        if package_index == 0 {
            continue;
        }
        slots.push(Slot {
            package_index,
            block_offset: u32_at(database, at + 8).ok_or("truncated slot")?,
        });
    }
    Ok(slots)
}

fn blob(database: &[u8], slot: Slot) -> Result<Vec<u8>, String> {
    let at = slot.block_offset as usize * BLOCK_SIZE;
    if u32_at(database, at) != Some(BLOB_MAGIC) {
        return Err(format!(
            "package {}: blob without its magic",
            slot.package_index
        ));
    }
    if u32_at(database, at + 4) != Some(slot.package_index) {
        return Err(format!(
            "package {}: blob belongs to another package",
            slot.package_index
        ));
    }
    let length = u32_at(database, at + 12).ok_or("truncated blob header")? as usize;
    database
        .get(at + BLOB_HEADER_SIZE..at + BLOB_HEADER_SIZE + length)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| format!("package {}: blob runs past the file", slot.package_index))
}
