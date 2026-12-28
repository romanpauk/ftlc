// MIT License, see LICENSE
// Copyright (c) 2026 Rysana, Inc.

#include "backend/backend.h"

namespace Ftl::Backend {

using namespace IR;

namespace {

constexpr u64 image_base = 0x400000;
constexpr u32 elf_headers_size = 64 + 4 * 56;
constexpr usize text_offset = target_os_windows ? os_info.max_page : (elf_headers_size + 15) & ~usize(15);
constexpr u64 page = os_info.max_page;

struct SymbolData {
    usize text_off, data_off, data_size, bss_end;
    u64 data_addr;
    usize ro_off, ro_size;
    u64 ro_addr;
    const Vec<u64>* glob_addr;
    const Vec<u8>* glob_live;
};
[[maybe_unused]] void append_symbols(
    Vec<u8>& head, Vec<u8>& tail, usize base, LinkImage& img, const IR::Module& m, const SymbolData& sd
) {
    auto pad = [&](usize a) {
        while ((base + tail.size()) % a) tail.push_back(0);
    };
    auto put = [&](const void* v, usize n) {
        tail.insert(tail.end(), static_cast<const u8*>(v), static_cast<const u8*>(v) + n);
    };
    auto put_v = [&](auto... v) { (put(&v, sizeof v), ...); };
    usize text_off = sd.text_off;
    Vec<Pair<usize, Function*>> fs;
    for (Function* f : m.funcs)
        if (f->text_pos >= 0) fs.push_back({usize(f->text_pos), f});
    stable_sort(fs, [](auto& a, auto& b) { return a.first < b.first; });
    enum : u16 { ShText = 1, ShData = 2, ShBss = 3, ShSymtab = 4, ShStrtab = 5, ShRodata = 6 };
    String strtab(1, '\0');
    pad(8);
    usize sym_off = base + tail.size();
    u8 zero[24] = {};
    put(zero, 24);
    struct Sym {
        StringView name;
        u8 type;
        u16 shndx;
        u64 addr, size;
    };
    Vec<Sym> syms;
    for (usize k = 0; k < fs.size(); ++k) {
        u64 addr = image_base + text_off + fs[k].first;
        u64 size = (k + 1 < fs.size() ? fs[k + 1].first : img.code_size) - fs[k].first;
        syms.push_back({fs[k].second->name, 2, ShText, addr, size});
    }
    if (img.debug || img.symbols)
        for (usize i = 0; i < m.globals.size(); ++i) {
            const Global& g = m.globals[i];
            if (!(*sd.glob_live)[i] || g.tls || g.name.empty() || g.name[0] == '.') continue;
            u64 addr = (*sd.glob_addr)[i];
            u16 sec = addr - sd.ro_addr < sd.ro_size ? ShRodata : g.zero ? ShBss : ShData;
            syms.push_back({g.name, 1, sec, addr, g.size});
        }
    UnorderedMap<StringView, u32> uses;
    for (const Sym& s : syms) ++uses[s.name];
    auto local = [&](const Sym& s) {
        StringView n = s.name;
        usize dot = n.rfind('.');
        bool numbered = dot != StringView::npos && dot + 1 < n.size()
            && std::all_of(n.begin() + dot + 1, n.end(), [](char c) { return c >= '0' && c <= '9'; });
        return uses[n] > 1 || numbered || n.find("(anonymous") != StringView::npos;
    };
    u32 n_local = 1;
    for (int pass = 0; pass < 2; ++pass)
        for (const Sym& s : syms) {
            if (local(s) != (pass == 0)) continue;
            n_local += pass == 0;
            u32 at = u32(strtab.size());
            append_shown_name(strtab, s.name);
            strtab += '\0';
            put_v(at, u8((pass == 0 ? 0x00 : 0x10) | s.type), u8{0}, s.shndx, s.addr, s.size);
        }
    usize sym_size = base + tail.size() - sym_off;
    usize str_off = base + tail.size();
    put(strtab.data(), strtab.size());
    Vec<Pair<const char*, String>> dwarf;
    if (img.debug) dwarf = dwarf_sections(img, image_base + text_off, m, *sd.glob_addr);
    Vec<usize> dwarf_off;
    for (auto& [name, bytes] : dwarf) {
        dwarf_off.push_back(base + tail.size());
        put(bytes.data(), bytes.size());
    }
    String shstr(1, '\0');
    auto shname = [&](const char* n) {
        u32 at = u32(shstr.size());
        shstr += n;
        shstr += '\0';
        return at;
    };
    usize shstr_off = base + tail.size();
    u32 n_text = shname(".text"), n_data = shname(".data"), n_bss = shname(".bss"), n_sym = shname(".symtab"),
        n_str = shname(".strtab"), n_ro = shname(".rodata");
    Vec<u32> n_dwarf;
    for (auto& d : dwarf) n_dwarf.push_back(shname(d.first));
    u32 n_shstr = shname(".shstrtab");
    put(shstr.data(), shstr.size());
    pad(8);
    usize sh_off = base + tail.size();
    auto sh = [&](u32 name, u32 type, u64 flags, u64 addr, u64 off, u64 size, u32 link, u32 info, u64 align,
                  u64 entsize) {
        put_v(name, type, flags, addr, off, size, link, info, align, entsize);
    };
    sh(0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    sh(n_text, 1, 6, image_base + text_off, text_off, img.code_size, 0, 0, img.code_align, 0);
    sh(n_data, 1, 3, sd.data_addr, sd.data_off, sd.data_size, 0, 0, 8, 0);
    sh(n_bss, 8, 3, sd.data_addr + sd.data_size, sd.data_off + sd.data_size, sd.bss_end - sd.data_size, 0, 0, 8,
       0);
    sh(n_sym, 2, 0, 0, sym_off, sym_size, ShStrtab, n_local, 8, 24);
    sh(n_str, 3, 0, 0, str_off, strtab.size(), 0, 0, 1, 0);
    sh(n_ro, 1, 2, sd.ro_addr, sd.ro_off, sd.ro_size, 0, 0, 8, 0);
    for (usize k = 0; k < dwarf.size(); ++k) sh(n_dwarf[k], 1, 0, 0, dwarf_off[k], dwarf[k].second.size(), 0, 0, 1, 0);
    sh(n_shstr, 3, 0, 0, shstr_off, shstr.size(), 0, 0, 1, 0);
    u16 shnum = u16(8 + dwarf.size());
    auto patch = [&](usize at, auto v) { std::memcpy(&head[at], &v, sizeof v); };
    patch(40, u64{sh_off}), patch(58, u16{64});
    patch(60, shnum), patch(62, u16(shnum - 1));
}

}

#if defined(FTL_OS_WINDOWS)
#include "os/windows/pe.h"
#endif

void write_executable(const char* path, LinkImage& img, IR::Module& m) {
    usize text_off = img.code_align > 16 && !target_os_windows
        ? (elf_headers_size + img.code_align - 1) & ~usize(img.code_align - 1)
        : text_offset;
    usize text_end = text_off + img.code_size;
    auto next_segment = [](u64 prev_end, usize off) {
        return ((prev_end + page - 1) & ~u64(page - 1)) + (target_os_windows ? 0 : off & (page - 1));
    };
    usize ro_off = (text_end + 15) & ~usize(15);
    u64 ro_addr = next_segment(image_base + text_end, ro_off);
    usize data_off = 0;
    u64 data_addr = 0;
    Vec<u8> glob_live(m.globals.size(), 0), str_live(m.strings.size(), 0);
    Vec<i32> work;
    for (auto& r : img.relocs) {
        if (r.kind != RelocKind::Abs32 && r.kind != RelocKind::Rel32 && r.kind != RelocKind::TpOff32
            && r.kind != RelocKind::A64MovAbs32
            && r.kind != RelocKind::A64MovTpOff32 && r.kind != RelocKind::A64AdrPage21)
            continue;
        if (r.is_string) str_live[r.index] = 1;
        else if (!glob_live[r.index]) {
            glob_live[r.index] = 1;
            work.push_back(r.index);
        }
    }
    while (!work.empty()) {
        i32 g = take_back(work);
        for (auto& r : m.globals[g].relocs) {
            if (r.global_index >= 0) {
                if (!glob_live[r.global_index]) {
                    glob_live[r.global_index] = 1;
                    work.push_back(r.global_index);
                }
            } else if (r.string_index >= 0) {
                str_live[r.string_index] = 1;
            }
        }
    }
    Vec<u8> ro_glob(m.globals.size(), 0);
    for (usize i = 0; i < m.globals.size(); ++i)
        ro_glob[i] = m.globals[i].readonly && !m.globals[i].zero && !m.globals[i].tls;
    for (i32 g : m.const_pool) ro_glob[g] = 1;
    Vec<u8> ro, data;
    {
        usize ro_bytes = 0, bytes = 64 + 64 + 64;
        for (usize i = 0; i < m.strings.size(); ++i)
            if (str_live[i]) ro_bytes += m.strings[i].size() + 1;
        for (usize i = 0; i < m.globals.size(); ++i)
            if (glob_live[i] && !(m.globals[i].zero && !m.globals[i].tls))
                (ro_glob[i] ? ro_bytes : bytes) +=
                    (m.globals[i].tls ? 2 * usize{m.globals[i].size} : m.globals[i].data.size()) + m.globals[i].align;
        ro.reserve(ro_bytes);
        data.reserve(bytes);
        prefault(data.data(), bytes);
    }
    Vec<u64> str_addr(m.strings.size(), 0), glob_addr(m.globals.size(), 0);
    UnorderedMap<StringView, u64> pooled;
    for (usize i = 0; i < m.strings.size(); ++i) {
        if (!str_live[i]) continue;
        auto [it, fresh] = pooled.emplace(StringView(m.strings[i]), ro_addr + ro.size());
        str_addr[i] = it->second;
        if (!fresh) continue;
        ro.insert(ro.end(), m.strings[i].begin(), m.strings[i].end());
        ro.push_back(0);
    }
    for (bool read_only : {true, false}) {
        if (!read_only) {
            data_off = (ro_off + ro.size() + 15) & ~usize(15);
            data_addr = next_segment(ro_addr + ro.size(), data_off);
        }
        Vec<u8>& buf = read_only ? ro : data;
        u64 base = read_only ? ro_addr : data_addr;
        for (usize i = 0; i < m.globals.size(); ++i) {
            auto& g = m.globals[i];
            if (g.zero || g.tls || !glob_live[i] || i32(i) == img.tcb || ro_glob[i] != read_only) continue;
            while ((base + buf.size()) % g.align) buf.push_back(0);
            glob_addr[i] = base + buf.size();
            buf.insert(buf.end(), g.data.begin(), g.data.end());
        }
    }
    auto align_data = [&](u32 al) {
        while ((data_addr + data.size()) % al) data.push_back(0);
    };
    auto image_at = [&](u64 addr) { return addr >= data_addr ? data.data() + (addr - data_addr) : ro.data() + (addr - ro_addr); };
    u32 tls_align = 64;
    for (usize i = 0; i < m.globals.size(); ++i)
        if (m.globals[i].tls && glob_live[i]) {
            if (m.globals[i].align > 4096)
                fatal("thread-local '%s' is aligned to %u bytes: ftlc supports at most 4096", m.globals[i].name.c_str(),
                      m.globals[i].align);
            tls_align = max(tls_align, m.globals[i].align);
        }
    align_data(tls_align);
    u64 tls_start = data_addr + data.size(), tls_init_start = 0;
    for (bool zero : {true, false})
        for (usize i = 0; i < m.globals.size(); ++i) {
            auto& g = m.globals[i];
            if (!g.tls || !glob_live[i] || g.zero != zero) continue;
            align_data(g.align);
            glob_addr[i] = data_addr + data.size();
            if (!zero && !tls_init_start) tls_init_start = glob_addr[i];
            if (g.zero) data.resize(data.size() + g.size, 0);
            else data.insert(data.end(), g.data.begin(), g.data.end());
        }
    align_data(tls_align);
    u64 tcb_addr = data_addr + data.size(), tls_size = tcb_addr - tls_start;
    u64 tls_init = tls_init_start ? tcb_addr - tls_init_start : 0;
    glob_addr[img.tcb] = tcb_addr;
    data.resize(data.size() + 64, 0);
    std::memcpy(data.data() + (tcb_addr - data_addr), &tcb_addr, 8);
    u64 tls_image = data_addr + data.size() - (tls_size - tls_init);
    data.resize(data.size() + tls_init, 0);
    usize bss = data.size();
    for (int big = 0; big < 2; ++big)
        for (usize i = 0; i < m.globals.size(); ++i) {
            auto& g = m.globals[i];
            if (!g.zero || g.tls || !glob_live[i] || (g.size >= (1u << 20)) != (big == 1)) continue;
            bss = (data_addr + bss + g.align - 1) / g.align * g.align - data_addr;
            glob_addr[i] = data_addr + bss;
            bss += g.size;
        }
    for (usize i = 0; i < m.globals.size(); ++i) {
        const auto& g = m.globals[i];
        if (g.zero || !glob_live[i]) continue;
        for (auto& r : g.relocs) {
            u64 v = (r.global_index >= 0 ? glob_addr[r.global_index] : str_addr[r.string_index])
                + u64(r.addend);
            std::memcpy(image_at(glob_addr[i]) + r.offset, &v, 8);
        }
    }
    if (tls_init)
        std::memcpy(data.data() + (tcb_addr + 64 - data_addr), data.data() + (tcb_addr - tls_init - data_addr), tls_init);
    for (usize i = 0; i < m.globals.size(); ++i)
        if (glob_live[i] && !m.globals[i].zero && m.globals[i].name == "__ftl_tls_info" && m.globals[i].size == 40) {
            u64 info[5] = {tls_image, tls_size, tcb_addr, tls_align, tls_init};
            std::memcpy(image_at(glob_addr[i]), info, 40);
            break;
        }
    static_assert(std::endian::native == std::endian::little, "patch32 stores the word's host bytes");
    auto patch32 = [&](u32 at, u32 v) { std::memcpy(img.code + at, &v, 4); };
    auto patch_or = [&](u32 at, u32 bits) {
        u32 w;
        std::memcpy(&w, img.code + at, 4);
        w |= bits;
        std::memcpy(img.code + at, &w, 4);
    };
    auto patch_i32 = [&](u32 at, i64 v, const char* what) {
        if (v != i32(v)) fatal("{} too large for 32-bit addressing", what);
        patch32(at, u32(v));
    };
    for (const Reloc& r : img.relocs) {
        switch (r.kind) {
            case RelocKind::A64Call26: {
                if (r.func->text_pos < 0 && r.func->undefined) break;
                if (r.func->text_pos < 0) fatal("internal: call to unemitted function '{}'", r.func->name);
                i64 off = r.func->text_pos - i64(r.at);
                if (off >= (i64{1} << 27) || off < -(i64{1} << 27)) fatal("text too large for a64 branches");
                patch_or(r.at, u32(off >> 2) & 0x3FFFFFF);
                break;
            }
            case RelocKind::A64MovAbs32:
            case RelocKind::A64MovTpOff32: {
                u64 addr = (r.is_string ? str_addr[r.index] : glob_addr[r.index]) + u64(r.addend);
                u32 v = r.kind == RelocKind::A64MovTpOff32 ? u32(addr - tcb_addr) : u32(addr);
                if (r.kind == RelocKind::A64MovAbs32 && addr > 0xffffffff) fatal("data segment too large for absolute addressing");
                patch_or(r.at, (v & 0xFFFF) << 5);
                patch_or(r.at + 4, (v >> 16) << 5);
                break;
            }
            case RelocKind::A64AdrPage21:
            case RelocKind::A64Lo12: {
                if constexpr (arch_info.arch != Arch::A64) break;
                u64 addr = glob_addr[r.index] + u64(r.addend);
                if (r.kind == RelocKind::A64AdrPage21) {
                    i64 pages = i64(addr >> 12) - i64((image_base + text_off + r.at) >> 12);
                    if (pages >= i64{1} << 20 || pages < -(i64{1} << 20)) fatal("data segment too far for adrp");
                    patch_or(r.at, u32(pages & 3) << 29 | (u32(pages >> 2) & 0x7FFFF) << 5);
                    break;
                }
                u32 w;
                std::memcpy(&w, img.code + r.at, 4);
                u32 scale = a64_lo12_scale(w);
                if (addr & ((1u << scale) - 1)) fatal("internal: a misaligned low-12 relocation");
                patch_or(r.at, u32((addr & 0xFFF) >> scale) << 10);
                break;
            }
            case RelocKind::CallRel32: {
                if (r.func->text_pos < 0 && r.func->undefined) break;
                if (r.func->text_pos < 0) fatal("internal: call to unemitted function '{}'", r.func->name);
                patch_i32(r.at, r.func->text_pos - i64(r.at + 4), "text");
                break;
            }
            case RelocKind::CallRel32Off:
                patch_i32(r.at, r.func->text_pos + r.addend - i64(r.at + 4), "text");
                break;
            case RelocKind::FuncAbs32:
            case RelocKind::TableAbs32: {
                i64 pos = r.kind == RelocKind::FuncAbs32 ? r.func->text_pos : r.func->table_pos;
                if (pos < 0) fatal("internal: table entry of unemitted function '{}'", r.func->name);
                patch_i32(r.at, i64(image_base + text_off + u64(pos)), "text");
                break;
            }
            case RelocKind::Abs32Code:
                patch_i32(r.at, i64(image_base + text_off + u64(r.addend)), "text");
                break;
            case RelocKind::Abs64Code: {
                u64 addr = image_base + text_off + u64(r.addend);
                std::memcpy(img.code + r.at, &addr, sizeof addr);
                break;
            }
            case RelocKind::TpOff32:
            case RelocKind::Rel32:
            case RelocKind::Abs32: {
                u64 addr = (r.is_string ? str_addr[r.index] : glob_addr[r.index]) + u64(r.addend);
                if (r.kind == RelocKind::Rel32) {
                    i64 rel = i64(addr - (image_base + text_off + r.at + 4));
                    if (rel != i32(rel))
                        fatal("static data too large: an object lies more than 2 GiB from the code (rip-relative "
                              "addressing of the small code model)");
                    patch32(r.at, u32(rel));
                    break;
                }
                if (r.kind == RelocKind::TpOff32) {
                    patch_i32(r.at, i64(addr - tcb_addr), "thread-local data");
                    break;
                }
                if (addr > 0x7fffffff) fatal("data segment too large for absolute addressing");
                patch32(r.at, u32(addr));
                break;
            }
        }
    }
#if defined(FTL_OS_WINDOWS)
    Vec<Pair<const char*, String>> debug;
    if (img.debug) debug = dwarf_sections(img, image_base + text_off, m, glob_addr);
    auto view = [](const void* p, usize n) { return StringView(static_cast<const char*>(p), n); };
    write_pe(path, img, m, image_base,
                    {{".text", image_base + text_off, view(img.code, img.code_size), img.code_size, 0x60000020},
                     {".rdata", ro_addr, view(ro.data(), ro.size()), ro.size(), 0x40000040},
                     {".data", data_addr, view(data.data(), data.size()), max<usize>(bss, 1), 0xC0000040}},
                    glob_addr, debug);
#else
    bool syms = img.debug || img.symbols || debug_env().syms != nullptr;
    Vec<u8> out(text_off, 0), tail;
    auto put = [&](usize at, auto... v) { ((std::memcpy(&out[at], &v, sizeof v), at += sizeof v), ...); };
    const u8 ident[16] = {0x7f, 'E', 'L', 'F', 2, 1, 1, 0};
    std::memcpy(out.data(), ident, 16);
    put(16, u16{2}, u16{arch_info.elf_machine}, u32{1}, u64{image_base + text_off}, u64{64});
    put(52, u16{64}, u16{56}, u16{4});
    constexpr u32 pt_load = 1, pt_gnu_stack = 0x6474e551, pf_x = 1, pf_w = 2, pf_r = 4;
    usize ph = 64;
    auto segment = [&](u32 type, u32 flags, u64 off, u64 addr, u64 file_size, u64 mem_size, u64 align) {
        put(ph, type, flags, off, addr, addr, file_size, mem_size, align);
        ph += 56;
    };
    segment(pt_load, pf_r | pf_x, 0, image_base, text_end, text_end, page);
    segment(pt_load, pf_r, ro_off, ro_addr, ro.size(), ro.size(), page);
    segment(pt_load, pf_r | pf_w, data_off, data_addr, data.size(), max<usize>(bss, 1), page);
    segment(pt_gnu_stack, pf_r | pf_w, 0, 0, 0, 0, 16);
    if (syms)
        append_symbols(out, tail, data_off + data.size(), img, m,
                       {text_off, data_off, data.size(), max<usize>(bss, data.size()), data_addr, ro_off,
                        ro.size(), ro_addr, &glob_addr, &glob_live});
    const u8 pad[16] = {};
    auto bytes = [](const void* p, usize n) { return StringView(static_cast<const char*>(p), n); };
    write_output_file(path,
                      {bytes(out.data(), out.size()), bytes(img.code, img.code_size), bytes(pad, ro_off - text_end),
                       bytes(ro.data(), ro.size()), bytes(pad, data_off - ro_off - ro.size()),
                       bytes(data.data(), data.size()), bytes(tail.data(), tail.size())},
                      true);
#endif
}

#if defined(FTL_ARCH_X64) && defined(FTL_OS_LINUX)
void write_elf_object(const char* path, LinkImage& img, IR::Module& m) {
    static_assert(std::endian::native == std::endian::little);
    enum : u32 { Progbits = 1, Symtab = 2, Strtab = 3, Rela = 4, Nobits = 8 };
    enum : u64 { Write = 1, Alloc = 2, Exec = 4, InfoLink = 64 };
    enum : u8 { Local = 0, GlobalSym = 1, Object = 1, Func = 2, SectionSym = 3 };
    enum : u32 { Abs64 = 1, Pc32 = 2, Plt32 = 4, Abs32Signed = 11 };
    enum : u16 { Text = 1, Data = 2, Bss = 3, Rodata = 4 };
    constexpr usize header_size = 64, section_size = 64, symbol_size = 24, rela_size = 24;
    struct Section {
        String name;
        u32 type;
        u64 flags, align;
        u64 entsize = 0;
        u32 link = 0, info = 0;
        u64 bss_size = 0;
        String bytes{};
    };
    Vec<Section> sections(1);
    auto add_section = [&](String name, u32 type, u64 flags, u64 align) {
        if (sections.size() >= 0xff00) fatal("too many sections for a native ELF object");
        u16 index = u16(sections.size());
        sections.push_back({std::move(name), type, flags, align});
        return index;
    };
    add_section(".text", Progbits, Alloc | Exec, img.code_align);
    add_section(".data", Progbits, Alloc | Write, 1);
    add_section(".bss", Nobits, Alloc | Write, 1);
    add_section(".rodata", Progbits, Alloc, 1);

    auto local_global = [](const Global& g) { return g.local || g.name.empty() || g.name.starts_with('.'); };
    Vec<u8> live(m.globals.size(), 0), string_live(m.strings.size(), 0);
    auto mark = [&](bool is_string, i32 index) {
        Vec<u8>& uses = is_string ? string_live : live;
        if (index < 0 || usize(index) >= uses.size()) fatal("internal: invalid relocation target in native ELF object");
        uses[index] = 1;
    };
    for (usize i = 0; i < m.globals.size(); ++i)
        if (!m.globals[i].undefined) live[i] = 1;
    for (const Reloc& r : img.relocs)
        if (r.kind == RelocKind::Abs32 || r.kind == RelocKind::Rel32) mark(r.is_string, r.index);
    for (const Global& g : m.globals)
        if (!g.undefined)
            for (const Global::Reloc& r : g.relocs) {
                bool is_string = r.global_index < 0;
                mark(is_string, is_string ? r.string_index : r.global_index);
            }

    auto align_up = [](u64 value, u64 align) { return (value + align - 1) & ~(align - 1); };
    struct Location {
        u16 section = 0;
        u64 offset = 0;
    };
    Vec<Location> objects(m.globals.size());
    Vec<u64> strings(m.strings.size(), 0);
    UnorderedMap<StringView, u64> pooled;
    for (usize i = 0; i < m.strings.size(); ++i) {
        if (!string_live[i]) continue;
        String& rodata = sections[Rodata].bytes;
        auto [it, fresh] = pooled.try_emplace(m.strings[i], rodata.size());
        strings[i] = it->second;
        if (fresh) rodata.append(m.strings[i]), rodata.push_back('\0');
    }
    Vec<u8> pooled_global(m.globals.size(), 0);
    for (i32 i : m.const_pool) pooled_global[i] = 1;
    StringMap<u16> named_sections{{".text", Text}, {".data", Data}, {".bss", Bss}, {".rodata", Rodata}};
    for (usize i = 0; i < m.globals.size(); ++i) {
        const Global& g = m.globals[i];
        if (!live[i]) continue;
        if (g.tls) fatal("thread-local object '{}' is unsupported in a native ELF object", g.name);
        if (g.undefined) continue;
        if (!std::has_single_bit(g.align)) fatal("internal: invalid alignment of global '{}'", g.name);
        bool readonly = g.readonly || pooled_global[i];
        u16 index = readonly ? Rodata : g.zero ? Bss : Data;
        if (!g.section.empty()) {
            if (g.section == ".note.GNU-stack" || g.section == ".symtab" || g.section == ".strtab"
                || g.section == ".shstrtab" || g.section.starts_with(".rela."))
                fatal("section '{}' is reserved in a native ELF object", g.section);
            auto [it, fresh] = named_sections.try_emplace(g.section, index);
            if (fresh) {
                bool bss = g.section.starts_with(".bss."), text = g.section.starts_with(".text."),
                     rodata = g.section.starts_with(".rodata.");
                u64 flags = Alloc | (text ? Exec : readonly || rodata ? 0 : Write);
                it->second = add_section(g.section, bss ? Nobits : Progbits, flags, 1);
            }
            index = it->second;
            if (index > Rodata && !readonly && !(sections[index].flags & Exec) && !g.section.starts_with(".rodata."))
                sections[index].flags |= Write;
        }
        Section& sec = sections[index];
        sec.align = max<u64>(sec.align, g.align);
        if (sec.type == Nobits) {
            if (!g.zero || !g.relocs.empty())
                fatal("global '{}' has a nonzero initializer in section '{}'", g.name, sec.name);
            u64 at = align_up(sec.bss_size, g.align);
            objects[i] = {index, at};
            sec.bss_size = at + g.size;
        } else {
            u64 base = index == Text ? img.code_size : 0;
            u64 at = align_up(base + sec.bytes.size(), g.align);
            objects[i] = {index, at};
            sec.bytes.resize(at - base + g.size, '\0');
            if (!g.data.empty()) {
                if (g.data.size() > g.size) fatal("internal: invalid initializer for global '{}'", g.name);
                std::memcpy(sec.bytes.data() + at - base, g.data.data(), g.data.size());
            }
        }
    }

    String symtab(symbol_size, '\0'), strtab(1, '\0');
    auto add_symbol = [&](StringView name, u8 binding, u8 type, Location loc, u64 size) {
        u32 at = 0;
        if (!name.empty()) {
            at = u32(strtab.size());
            if (binding == Local) append_shown_name(strtab, name);
            else strtab.append(name);
            strtab.push_back('\0');
        }
        u32 index = u32(symtab.size() / symbol_size);
        auto put = [&](auto... v) { (put_le(symtab, v), ...); };
        put(at, u8(binding << 4 | type), u8{0}, loc.section, loc.offset, size);
        return index;
    };
    u32 text_symbol = add_symbol({}, Local, SectionSym, {Text, 0}, 0);
    u32 rodata_symbol = add_symbol({}, Local, SectionSym, {Rodata, 0}, 0);
    Vec<u32> object_symbols(m.globals.size(), 0);
    UnorderedMap<const Function*, u32> function_symbols;
    u32 first_global = 0;
    for (bool local : {true, false}) {
        if (!local) first_global = u32(symtab.size() / symbol_size);
        u8 binding = local ? Local : GlobalSym;
        for (const FuncDebug& d : img.funcs) {
            const Function& f = *d.func;
            if (bool(f.attrs & FnAttr::Internal) != local) continue;
            function_symbols.emplace(&f, add_symbol(f.name, binding, Func, {Text, d.entry}, d.end - d.entry));
        }
        for (usize i = 0; i < m.globals.size(); ++i) {
            const Global& g = m.globals[i];
            if (!live[i] || local_global(g) != local) continue;
            if (local && g.undefined) fatal("undefined local object '{}' in native ELF object", g.name);
            object_symbols[i] = add_symbol(g.name, binding, Object, objects[i], g.undefined ? 0 : g.size);
        }
        if (local) continue;
        for (const Reloc& r : img.relocs) {
            if (!r.func || function_symbols.contains(r.func)) continue;
            if (!r.func->undefined || r.func->attrs & FnAttr::Internal)
                fatal("internal: unemitted function '{}' in native ELF object", r.func->name);
            function_symbols.emplace(r.func, add_symbol(r.func->name, binding, Func, {}, 0));
        }
    }
    Vec<String> relas(sections.size());
    auto add_rela = [&](u16 section, u64 offset, u32 type, u32 symbol, i64 addend) {
        auto put = [&](auto... v) { (put_le(relas[section], v), ...); };
        put(offset, u64(symbol) << 32 | type, addend);
    };
    auto target = [&](bool is_string, i32 i, i64& addend) {
        if (!is_string) return object_symbols[i];
        addend += i64(strings[i]);
        return rodata_symbol;
    };
    auto text_reloc_width = [](RelocKind kind) {
        return kind == RelocKind::FuncAbs32 || kind == RelocKind::Abs64Code ? 8u : 4u;
    };
    for (const Reloc& r : img.relocs) {
        if (r.at > img.code_size || img.code_size - r.at < text_reloc_width(r.kind))
            fatal("internal: invalid text relocation in native ELF object");
        i64 addend = r.addend;
        u32 type = Abs32Signed, symbol;
        switch (r.kind) {
            case RelocKind::CallRel32:
            case RelocKind::CallRel32Off:
                symbol = function_symbols.at(r.func);
                type = r.kind == RelocKind::CallRel32 && !(r.func->attrs & FnAttr::Internal) ? Plt32 : Pc32;
                // LinkImage PC-relative addends are measured from the end of the field.
                addend -= 4;
                break;
            case RelocKind::FuncAbs32:
                symbol = function_symbols.at(r.func);
                type = Abs64;
                break;
            case RelocKind::TableAbs32:
                if (r.func->table_pos < 0) fatal("internal: missing function table for '{}'", r.func->name);
                symbol = text_symbol;
                addend += r.func->table_pos;
                break;
            case RelocKind::Abs32Code:
                symbol = text_symbol;
                break;
            case RelocKind::Abs64Code:
                symbol = text_symbol;
                type = Abs64;
                break;
            case RelocKind::Rel32:
                type = Pc32;
                addend -= 4;
                [[fallthrough]];
            case RelocKind::Abs32:
                symbol = target(r.is_string, r.index, addend);
                break;
            default:
                fatal("unsupported text relocation {} in native ELF object", unsigned(r.kind));
        }
        add_rela(Text, r.at, type, symbol, addend);
    }
    for (usize i = 0; i < m.globals.size(); ++i) {
        const Global& g = m.globals[i];
        if (g.undefined) continue;
        Location loc = objects[i];
        for (const Global::Reloc& r : g.relocs) {
            if (r.offset > g.size || g.size - r.offset < 8) fatal("internal: invalid data relocation in global '{}'", g.name);
            i64 addend = r.addend;
            bool is_string = r.global_index < 0;
            u32 symbol = target(is_string, is_string ? r.string_index : r.global_index, addend);
            add_rela(loc.section, loc.offset + r.offset, Abs64, symbol, addend);
        }
    }

    add_section(".note.GNU-stack", Progbits, 0, 1);
    u16 symbol_section = add_section(".symtab", Symtab, 0, 8);
    u16 string_section = add_section(".strtab", Strtab, 0, 1);
    sections[symbol_section].bytes = std::move(symtab);
    sections[symbol_section].entsize = symbol_size;
    sections[symbol_section].link = string_section;
    sections[symbol_section].info = first_global;
    sections[string_section].bytes = std::move(strtab);
    for (u16 i = 1; i < relas.size(); ++i) {
        if (relas[i].empty()) continue;
        u16 index = add_section(".rela" + sections[i].name, Rela, InfoLink, 8);
        Section& sec = sections[index];
        sec.bytes = std::move(relas[i]);
        sec.entsize = rela_size;
        sec.link = symbol_section;
        sec.info = i;
    }
    u16 section_names = add_section(".shstrtab", Strtab, 0, 1);
    Vec<u32> names(sections.size(), 0);
    String& shstrtab = sections[section_names].bytes;
    shstrtab.push_back('\0');
    for (usize i = 1; i < sections.size(); ++i) {
        names[i] = u32(shstrtab.size());
        shstrtab.append(sections[i].name);
        shstrtab.push_back('\0');
    }

    String contents(header_size, '\0'), headers(section_size, '\0');
    for (usize i = 1; i < sections.size(); ++i) {
        const Section& sec = sections[i];
        u64 offset = align_up(contents.size(), sec.align);
        u64 size = sec.bss_size;
        if (sec.type != Nobits) {
            contents.resize(offset, '\0');
            if (i == Text && img.code_size) {
                contents.append(reinterpret_cast<const char*>(img.code), img.code_size);
                for (const Reloc& r : img.relocs)
                    std::memset(contents.data() + offset + r.at, 0, text_reloc_width(r.kind));
            }
            contents.append(sec.bytes);
            size = contents.size() - offset;
        }
        auto put = [&](auto... v) { (put_le(headers, v), ...); };
        put(names[i], sec.type, sec.flags, u64{0}, offset, size, sec.link, sec.info, sec.align, sec.entsize);
    }
    contents.resize(align_up(contents.size(), 8), '\0');
    const u8 ident[16] = {0x7f, 'E', 'L', 'F', 2, 1, 1, 0};
    usize at = sizeof ident;
    std::memcpy(contents.data(), ident, at);
    auto put = [&](auto... v) { ((std::memcpy(contents.data() + at, &v, sizeof v), at += sizeof v), ...); };
    put(u16{1}, u16{arch_info.elf_machine}, u32{1}, u64{0}, u64{0}, u64(contents.size()), u32{0});
    put(u16{header_size}, u16{0}, u16{0}, u16{section_size}, u16(sections.size()), section_names);
    write_output_file(path, {contents, headers}, false);
}
#endif

String object_file(const String& payload) {
    const char shstr[] = "\0.ftlc.tu\0.shstrtab";
    u64 data = 64, strtab = data + payload.size(), shoff = (strtab + sizeof shstr + 7) & ~u64{7};
    String out;
    out.reserve(shoff + 3 * 64);
    auto put = [&](auto... v) { (put_le(out, v), ...); };
    out +=
        "\x7f"
        "ELF";
    out += '\x02', out += '\x01', out += '\x01', out += '\0';
    out.append(8, '\0');
    put(u16{1}, u16{arch_info.elf_machine}, u32{1}, u64{0}, u64{0}, shoff, u32{0});
    put(u16{64}, u16{0}, u16{0}, u16{64}, u16{3}, u16{2});
    out += payload;
    out.append(shstr, sizeof shstr);
    out.append(shoff - out.size(), '\0');
    auto section = [&](u32 name, u32 type, u64 off, u64 size) {
        put(name, type, u64{0}, u64{0}, off, size, u32{0}, u32{0}, u64{1}, u64{0});
    };
    out.append(64, '\0');
    section(1, 1, data, payload.size());
    section(10, 3, strtab, sizeof shstr);
    return out;
}

StringView object_unit_section(StringView o) {
    if (o.size() < 64
        || !o.starts_with("\x7f"
                          "ELF")
        || get_le<u16>(o, 16) != 1)
        return {};
    u64 shoff = get_le<u64>(o, 40);
    u16 shnum = get_le<u16>(o, 60), shstrndx = get_le<u16>(o, 62);
    if (shoff > o.size() || u64{shnum} * 64 > o.size() - shoff || shstrndx >= shnum) return {};
    auto sh = [&](u32 k, u32 field) { return shoff + u64{k} * 64 + field; };
    u64 str_off = get_le<u64>(o, sh(shstrndx, 24));
    for (u32 k = 1; k < shnum; ++k) {
        u64 name = str_off + get_le<u32>(o, sh(k, 0)), off = get_le<u64>(o, sh(k, 24)),
            size = get_le<u64>(o, sh(k, 32));
        if (name < o.size() && o.substr(name).starts_with(StringView(".ftlc.tu\0", 9)) && off <= o.size()
            && size <= o.size() - off)
            return o.substr(off, size);
    }
    return {};
}

}
