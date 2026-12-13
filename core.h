#pragma once
#include <algorithm>
#include <cstdint>
#include <cctype>
#include <cstring>
#include <functional>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace sk {
using Bytes = std::vector<uint8_t>;
using Reader = std::function<Bytes(uint64_t, size_t)>;
inline void require(bool ok, const char* text) { if (!ok) throw std::runtime_error(text); }
inline uint64_t add(uint64_t a, uint64_t b) {
    require(b <= UINT64_MAX - a, "Address overflow."); return a + b;
}
template<class T> T field(const Bytes& b, size_t off) {
    require(off <= b.size() && sizeof(T) <= b.size() - off, "Truncated structure.");
    T value; std::memcpy(&value, b.data() + off, sizeof(value)); return value;
}
inline Bytes exact(const Reader& read, uint64_t addr, size_t size) {
    require(size > 0 && size <= 0x100000, "Read length must be 1..100000 hex.");
    add(addr, size - 1); auto b = read(addr, size);
    require(b.size() == size, "Partial read; no zero padding allowed."); return b;
}
inline uint64_t hex(std::string s) {
    s.erase(std::remove(s.begin(), s.end(), '`'), s.end());
    if (s.rfind("0x", 0) == 0 || s.rfind("0X", 0) == 0) s.erase(0, 2);
    require(!s.empty() && s.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos,
        "Expected a hexadecimal number (no expressions).");
    size_t n; auto value = std::stoull(s, &n, 16);
    require(n == s.size(), "Invalid hexadecimal number."); return value;
}
inline Bytes hexbytes(const std::string& s) {
    require(!s.empty() && s.size() % 2 == 0 && s.size() <= 512, "Use 1..256 bytes as contiguous hex pairs.");
    Bytes b; for (size_t i = 0; i < s.size(); i += 2) b.push_back(static_cast<uint8_t>(hex(s.substr(i, 2))));
    return b;
}
inline std::vector<std::string> split(const std::string& s) {
    std::istringstream in(s); std::vector<std::string> a;
    for (std::string word; in >> word;) a.push_back(word); return a;
}
struct Section { uint32_t start, size, flags; bool operator==(const Section&) const = default; };
struct Image {
    uint64_t base{}; uint32_t size{}, timestamp{}; Bytes rsds;
    std::vector<Section> sections;
    bool operator==(const Image&) const = default;
    bool contains(uint64_t address, size_t count) const {
        return count && address >= base && address - base < size && count <= size - (address - base);
    }
    bool executable(uint64_t address) const {
        if (!contains(address, 1)) return false;
        auto rva = address - base;
        for (const auto& s : sections)
            if ((s.flags & 0x20000000) && rva >= s.start && rva - s.start < s.size) return true;
        return false;
    }
};
inline Image inspect(const Reader& read, uint64_t base) {
    require((base & 0xfff) == 0, "PE base must be page aligned.");
    auto dos = exact(read, base, 64);
    require(field<uint16_t>(dos, 0) == 0x5a4d, "No MZ header at this address.");
    auto peoff = field<uint32_t>(dos, 60);
    require(peoff >= 64 && peoff <= 0x100000, "Invalid PE offset.");
    auto pe = exact(read, add(base, peoff), 264);
    require(field<uint32_t>(pe, 0) == 0x4550 && field<uint16_t>(pe, 4) == 0x8664 &&
        field<uint16_t>(pe, 24) == 0x20b, "Expected an AMD64 PE32+ image.");
    auto optional = field<uint16_t>(pe, 20), sections = field<uint16_t>(pe, 6);
    require(optional >= 240 && optional <= 4096 && sections > 0 && sections <= 96, "Invalid PE headers.");
    Image image{base, field<uint32_t>(pe, 80), field<uint32_t>(pe, 8), {}, {}};
    require(image.size >= 4096 && image.size <= 0x10000000, "Invalid SizeOfImage.");
    add(base, image.size - 1);
    auto range = [&](uint32_t rva, uint32_t count) {
        require(rva < image.size && count && count <= image.size - rva, "PE data lies outside the image.");
    };
    auto sectionRva = peoff + 24 + optional;
    range(sectionRva, sections * 40);
    auto table = exact(read, add(base, sectionRva), sections * 40);
    for (size_t i = 0; i < sections; ++i) {
        Section s{field<uint32_t>(table, i * 40 + 12), field<uint32_t>(table, i * 40 + 8), field<uint32_t>(table, i * 40 + 36)};
        if (s.size) range(s.start, s.size); image.sections.push_back(s);
    }
    require(field<uint32_t>(pe, 132) > 6, "No debug directory.");
    auto drva = field<uint32_t>(pe, 184), dsize = field<uint32_t>(pe, 188);
    require(dsize && dsize <= 28 * 64 && dsize % 28 == 0, "Invalid debug directory."); range(drva, dsize);
    auto dirs = exact(read, add(base, drva), dsize);
    for (size_t i = 0; i < dirs.size(); i += 28) {
        if (field<uint32_t>(dirs, i + 12) != 2) continue;
        auto n = field<uint32_t>(dirs, i + 16), rva = field<uint32_t>(dirs, i + 20);
        require(n >= 25 && n <= 4096, "Invalid CodeView record."); range(rva, n);
        auto cv = exact(read, add(base, rva), n);
        if (field<uint32_t>(cv, 0) != 0x53445352) continue;
        auto end = std::find(cv.begin() + 24, cv.end(), 0);
        require(end != cv.end(), "Unterminated PDB name.");
        std::string name(cv.begin() + 24, end);
        auto slash = name.find_last_of("/\\"); if (slash != std::string::npos) name.erase(0, slash + 1);
        std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        require(name == "securekernel.pdb", "This image is not identified as securekernel.pdb.");
        image.rsds.assign(cv.begin(), cv.begin() + 24);
        require(std::any_of(cv.begin() + 4, cv.begin() + 20, [](auto c) { return c != 0; }), "Empty PDB GUID.");
        return image;
    }
    throw std::runtime_error("No Secure Kernel RSDS identity available in target memory.");
}
struct Gate {
    bool owned = false; uint32_t system = UINT32_MAX; int vtl = -1;
    void check(uint32_t cls, uint32_t qualifier, uint32_t status, uint32_t count, uint32_t id) const {
        // SDK: DEBUG_CLASS_KERNEL=1, DEBUG_KERNEL_EXDI_DRIVER=2, DEBUG_STATUS_BREAK=6.
        require(owned && cls == 1 && qualifier == 2 && status == 6 && count == 1 && id == system,
            "Refused: use the SK EXDI adapter with exactly one target, stopped.");
    }
};
inline void plausible(const Bytes& b) {
    require(!b.empty() && !std::all_of(b.begin(), b.end(), [](auto c) { return c == 0; }) &&
        !std::all_of(b.begin(), b.end(), [](auto c) { return c == 255; }), "Zero/FF-filled bytes: invalid code mapping suspected.");
}
}
