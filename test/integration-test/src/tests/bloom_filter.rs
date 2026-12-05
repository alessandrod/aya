use aya::{
    EbpfLoader,
    maps::{Array, MapError, MapType, bloom_filter::BloomFilter},
    programs::{UProbe, uprobe::UProbeScope},
    sys::is_map_supported,
};
use integration_common::bloom_filter::{
    CONTAINS_ABSENT_INDEX, CONTAINS_PRESENT_INDEX, INSERT_INDEX,
};
use rstest::rstest;

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn trigger_bloom_insert(result_index: u32, value: u32) {
    core::hint::black_box(result_index);
    core::hint::black_box(value);
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn trigger_bloom_contains(result_index: u32, value: u32) {
    core::hint::black_box(result_index);
    core::hint::black_box(value);
}

#[rstest]
#[case::legacy(
    "RESULT_LEGACY",
    "FILTER_LEGACY",
    "bloom_filter_insert_legacy",
    "bloom_filter_contains_legacy"
)]
#[case::btf(
    "RESULT",
    "FILTER",
    "btf_bloom_filter_insert",
    "btf_bloom_filter_contains"
)]
#[test_attr(test_log::test)]
fn bloom_filter_basic(
    #[case] result_map: &str,
    #[case] filter_map: &str,
    #[case] insert_prog: &str,
    #[case] contains_prog: &str,
) {
    if !is_map_supported(MapType::BloomFilter).unwrap() {
        eprintln!("skipping test - bloom filter map not supported");
        return;
    }

    let object = aya_obj::Object::parse(crate::BLOOM_FILTER).unwrap();
    assert_eq!(object.maps["FILTER"].map_extra(), 3);

    let directory = tempfile::Builder::new()
        .prefix("bloom-pin-")
        .tempdir_in("/sys/fs/bpf")
        .unwrap();
    let mut bpf = EbpfLoader::new()
        .default_map_pin_directory(directory.path())
        .load(crate::BLOOM_FILTER)
        .expect("load bloom_filter program");

    for (prog_name, symbol) in [
        (insert_prog, "trigger_bloom_insert"),
        (contains_prog, "trigger_bloom_contains"),
    ] {
        let prog: &mut UProbe = bpf
            .program_mut(prog_name)
            .unwrap_or_else(|| panic!("missing program {prog_name}"))
            .try_into()
            .unwrap_or_else(|err| panic!("program {prog_name} is not a uprobe: {err}"));
        prog.load()
            .unwrap_or_else(|err| panic!("load {prog_name}: {err}"));
        prog.attach([symbol], "/proc/self/exe", UProbeScope::CallingProcess)
            .unwrap_or_else(|err| panic!("attach {prog_name}: {err}"));
    }

    let array = Array::<_, i32>::try_from(bpf.take_map(result_map).unwrap()).unwrap();
    let mut filter = BloomFilter::<_, u32>::try_from(bpf.take_map(filter_map).unwrap()).unwrap();
    const PRESENT: u32 = 1337;
    const ABSENT: u32 = 1337_1337;
    const USER_PRESENT: u32 = 42_4242;
    const USER_ABSENT: u32 = 7_777_777;

    trigger_bloom_insert(INSERT_INDEX, PRESENT);
    assert_eq!(array.get(&INSERT_INDEX, 0).unwrap(), 0);

    trigger_bloom_contains(CONTAINS_PRESENT_INDEX, PRESENT);
    assert_eq!(array.get(&CONTAINS_PRESENT_INDEX, 0).unwrap(), 0);

    trigger_bloom_contains(CONTAINS_ABSENT_INDEX, ABSENT);
    let absent_status = array.get(&CONTAINS_ABSENT_INDEX, 0).unwrap();
    // Bloom filters can yield false positives; treat both a miss (-ENOENT) and a hit (0) as valid.
    assert!(
        absent_status == -libc::ENOENT || absent_status == 0,
        "unexpected BloomFilter result for absent value: {absent_status}"
    );

    filter.contains(&PRESENT, 0).unwrap();

    match filter.contains(&USER_ABSENT, 0) {
        Ok(())
        // Bloom filters can yield false positives; treat both a miss and a hit as valid.
        | Err(MapError::ElementNotFound) => {}
        Err(err) => {
            panic!("unexpected BloomFilter::contains result for absent value: {err}")
        }
    }

    filter.insert(&USER_PRESENT, 0).unwrap();
    filter.contains(&USER_PRESENT, 0).unwrap();

    trigger_bloom_contains(CONTAINS_PRESENT_INDEX, USER_PRESENT);
    assert_eq!(array.get(&CONTAINS_PRESENT_INDEX, 0).unwrap(), 0);
}
