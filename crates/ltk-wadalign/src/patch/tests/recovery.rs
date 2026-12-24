use super::*;
use fs_err as fs;

#[test]
fn originals_pack_add_indexes_multiple_entries() {
    let dir = tempfile::tempdir().unwrap();
    let pack = OriginalsPack::new(dir.path().join(STATE_PACK));
    let first = content_digest(b"first");
    let second = content_digest(b"second");

    pack.add(&[(&first, b"first"), (&second, b"second")])
        .unwrap();

    assert!(pack.has(&first));
    assert!(pack.has(&second));
    assert_eq!(pack.read(&first).unwrap(), b"first");
    assert_eq!(pack.read(&second).unwrap(), b"second");
}

#[test]
fn restore_preserves_record_if_originals_are_invalid() {
    let dir = tempfile::tempdir().unwrap();
    let store = PatchStore::new(dir.path().join("state"));
    let game_path = dir.path().join("Global.wad.client");
    let (size, toc_sha256) = make_fake_wad(&game_path, b"original");
    let patch = Patch {
        final_dir: dir.path().to_owned(),
        labels: vec![],
        wads: vec![PatchedWad {
            game_path: game_path.clone(),
            size,
            toc_sha256,
            slots: vec![PatchSlot {
                off: (HEADER_SIZE + ENTRY_SIZE) as u32,
                csz: 8,
                data: b"modified".to_vec(),
                orig: None,
                orig_digest: content_digest(b"original"),
                new_digest: content_digest(b"modified"),
            }],
        }],
    };

    store.apply(&patch, Duration::ZERO, &|| false).unwrap();
    let record = fs::read(&store.json_path).unwrap();
    let restore = || store.restore(Duration::ZERO, &|| false, None);

    fs::write(&store.bin_path, b"bad").unwrap();
    assert!(matches!(restore(), Err(Error::PatchRecordLost(_))));
    assert_eq!(fs::read(&store.json_path).unwrap(), record);

    fs::write(&store.bin_path, b"original").unwrap();
    let mut invalid: RecordState = serde_json::from_slice(&record).unwrap();
    invalid.wads[0].slots[0].orig_at = Some(usize::MAX);
    fs::write(&store.json_path, serde_json::to_vec(&invalid).unwrap()).unwrap();
    assert!(matches!(restore(), Err(Error::PatchRecordLost(_))));
    assert!(fs::read(&game_path).unwrap().ends_with(b"modified"));

    fs::write(&store.json_path, record).unwrap();
    assert!(restore().unwrap());
    assert!(fs::read(&game_path).unwrap().ends_with(b"original"));
}
