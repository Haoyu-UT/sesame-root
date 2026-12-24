/* Host tests for the pipe R/W carrier's pure arithmetic and entry encoding. */
#include "support/pipe_rw.h"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace {
    pipe_rw_facts sample_facts() {
        pipe_rw_facts f{};
        f.anon_pipe_buf_ops = 0x1168c10;
        f.info_size = 184;
        f.info_alloc = 192;
        f.bufs = 168;
        f.head = 96;
        f.tail = 100;
        f.buffer_size = 40;
        f.ring_bytes = 640;
        f.buffer_page = 0;
        f.buffer_offset = 8;
        f.buffer_len = 12;
        f.buffer_ops = 16;
        f.buffer_flags = 24;
        f.buffer_private = 32;
        f.struct_page_size = 64;
        f.page_offset_base = 0xffffff8000000000ULL;
        f.vmemmap_start = 0xfffffffe00000000ULL;
        f.image_base = 0xffffffc008000000ULL;
        f.image_phys_load = 0x40000000ULL;
        f.phys_offset = 0x40000000ULL;
        f.image_window = 0x4000000ULL;
        return f;
    }
}

int main() {
    const pipe_rw_facts f = sample_facts();
    assert(pipe_rw_facts_complete(&f));
    pipe_rw_facts broken = f;
    broken.anon_pipe_buf_ops = 0;
    assert(!pipe_rw_facts_complete(&broken));

    /* Linear-map addresses pass through; image VAs translate to their direct
     * alias; vmalloc-shaped addresses are refused. */
    assert(pipe_rw_direct_of_va(&f, 0xffffff8000001000ULL) ==
           0xffffff8000001000ULL);
    assert(pipe_rw_direct_of_va(&f, 0xffffffc008000200ULL) ==
           0xffffff8000000200ULL);
    assert(pipe_rw_direct_of_va(&f, 0xffffffc100000000ULL) == 0);
    assert(pipe_rw_direct_of_va(&f, 0xffffffd000001000ULL) == 0);

    /* struct page = vmemmap + pfn_rel * sizeof(page) (arm64 memstart-shifted). */
    assert(pipe_rw_page_of_va(&f, 0xffffff8000000000ULL) ==
           0xfffffffe00000000ULL);
    assert(pipe_rw_page_of_va(&f, 0xffffff8000002000ULL) ==
           0xfffffffe00000080ULL);
    assert(pipe_rw_page_of_va(&f, 0xffffffc008002000ULL) ==
           0xfffffffe00000080ULL);
    assert(pipe_rw_page_of_va(&f, 0xffffffd000000000ULL) == 0);

    /* A physical page -> its direct-map alias. */
    assert(pipe_rw_pfn_va(&f, 0x40000ULL) == 0xffffff8000000000ULL);
    assert(pipe_rw_pfn_va(&f, 0x40001ULL) == 0xffffff8000001000ULL);
    assert(pipe_rw_pfn_va(&f, 0x100ULL) == 0);

    assert(pipe_rw_ops_va(&f) == 0xffffffc008000000ULL + 0x1168c10ULL);

    /* Entry encoding: every field at its BTF offset. */
    uint8_t entry[40];
    pipe_rw_put_entry(&f, entry, 0x1111ULL, 0x2222ULL, 0x333, 0x444, 0x10);
    uint64_t w64 = 0;
    uint32_t w32 = 0;
    std::memcpy(&w64, entry + 0, 8);
    assert(w64 == 0x2222ULL);
    std::memcpy(&w32, entry + 8, 4);
    assert(w32 == 0x333);
    std::memcpy(&w32, entry + 12, 4);
    assert(w32 == 0x444);
    std::memcpy(&w64, entry + 16, 8);
    assert(w64 == 0x1111ULL);
    std::memcpy(&w32, entry + 24, 4);
    assert(w32 == 0x10);
    std::memcpy(&w64, entry + 32, 8);
    assert(w64 == 0);

    /* Arm the marker page's bufs[1] entry. */
    pipe_rw p{};
    p.facts = f;
    uint8_t marker[4096] = {};
    p.marker = marker;
    p.marker_len = sizeof(marker);
    p.ops_va = pipe_rw_ops_va(&f);
    const uint64_t image_target = f.image_base + 0x2000ULL + 0x123ULL;
    assert(pipe_rw_arm_read(&p, image_target, 16) == 0);
    std::memcpy(&w64, marker + 40 + 0, 8);
    assert(w64 == 0xfffffffe00000080ULL);
    std::memcpy(&w32, marker + 40 + 8, 4);
    assert(w32 == 0x123);
    std::memcpy(&w32, marker + 40 + 12, 4);
    assert(w32 == 16);
    std::memcpy(&w64, marker + 40 + 16, 8);
    assert(w64 == p.ops_va);
    std::memcpy(&w32, marker + 40 + 24, 4);
    assert(w32 == 0);

    assert(pipe_rw_arm_write(&p, image_target, 8) == 0);
    std::memcpy(&w32, marker + 40 + 12, 4);
    assert(w32 == 0);
    std::memcpy(&w32, marker + 40 + 24, 4);
    assert(w32 == PIPE_RW_FLAG_CAN_MERGE);
    /* Merge preconditions: 0 < len < 4096 and offset + len <= 4096. */
    assert(pipe_rw_arm_write(&p, image_target, 0) == -1);
    assert(pipe_rw_arm_write(&p, image_target, 4096) == -1);
    const uint64_t page_end = f.page_offset_base + 0xffe;
    assert(pipe_rw_arm_write(&p, page_end, 3) == -1);
    assert(pipe_rw_arm_write(&p, page_end, 2) == 0);
    assert(pipe_rw_arm_write(&p, 0xffffffd000000000ULL, 8) == -1);

    /* Marker aliases follow select_candidate. */
    p.cand_pfn[0] = 0x40003ULL;
    p.cand_pfn[1] = 0x40007ULL;
    p.cand_count = 2;
    assert(pipe_rw_select_candidate(&p, 1) == 0);
    assert(pipe_rw_marker_va(&p) == 0xffffff8000007000ULL);
    assert(pipe_rw_marker_magic_va(&p) ==
           0xffffff8000007000ULL + PIPE_RW_MAGIC_OFF);
    assert(pipe_rw_select_candidate(&p, 2) == -1);

    std::printf("pipe_rw_test: ok\n");
    return 0;
}
