// BIT STRING: the unused-bits byte its content opens with, the rules that byte
// has to obey, and the order X.690 numbers the bits in.
#include "derstrict/derstrict.hpp"

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <vector>

#include "harness.hpp"

using namespace derstrict;

namespace {

std::vector<std::uint8_t> bytes(std::initializer_list<int> values) {
    return std::vector<std::uint8_t>(values.begin(), values.end());
}

parser over(const std::vector<std::uint8_t>& data) { return parser{data.data(), data.size()}; }

void reads_a_bit_string() {
    const auto data = bytes({0x03, 0x02, 0x00, 0xA0});
    auto p = over(data);

    const auto b = p.bits();
    CHECK(b.has_value());
    if (!b) return;
    CHECK(b->bytes == data.data() + 3);  // past the unused-bits byte
    CHECK(b->size == 1u);
    CHECK(b->unused == 0u);
    CHECK(!b->empty());
    CHECK(b->bit_count() == 8u);
    CHECK(b->bit(0));
    CHECK(!b->bit(1));
    CHECK(b->bit(2));
    CHECK(!b->bit(7));
    CHECK(p.at_end());
}

// The count is of bits in the last byte, so a multi-byte string is numbered
// straight through from the most significant bit of the first one.
void the_bits_are_numbered_from_the_first_byte() {
    const auto data = bytes({0x03, 0x04, 0x04, 0xDE, 0xAD, 0xB0});
    auto p = over(data);

    const auto b = p.bits();
    CHECK(b.has_value());
    if (!b) return;
    CHECK(b->size == 3u);
    CHECK(b->unused == 4u);
    CHECK(b->bit_count() == 20u);
    CHECK(b->bit(0));   // 0xDE
    CHECK(b->bit(1));
    CHECK(!b->bit(2));
    CHECK(b->bit(8));   // 0xAD
    CHECK(!b->bit(9));
    CHECK(b->bit(16));  // 0xB0
    CHECK(!b->bit(17));
    CHECK(b->bit(19));
    CHECK(p.at_end());
}

// Past the last bit there is nothing to read, including in the byte the unused
// bits were counted off.
void bit_reads_nothing_past_the_last_bit() {
    const auto data = bytes({0x03, 0x02, 0x01, 0x02});
    auto p = over(data);

    const auto b = p.bits();
    CHECK(b.has_value());
    if (!b) return;
    CHECK(b->bit_count() == 7u);
    CHECK(b->bit(6));
    CHECK(!b->bit(7));
    CHECK(!b->bit(8));
    CHECK(!b->bit(1000));
}

// One content byte is the count and nothing else: an empty string, which has no
// last byte and so leaves no bits unused.
void an_empty_bit_string_has_no_bits() {
    const auto data = bytes({0x03, 0x01, 0x00});
    auto p = over(data);

    const auto b = p.bits();
    CHECK(b.has_value());
    if (!b) return;
    CHECK(b->empty());
    CHECK(b->size == 0u);
    CHECK(b->unused == 0u);
    CHECK(b->bit_count() == 0u);
    CHECK(!b->bit(0));
    CHECK(p.at_end());
}

// Each count from zero to seven is one DER writes, and it decides where the
// value ends.
void every_count_from_zero_to_seven_is_read() {
    for (int unused = 0; unused <= 7; ++unused) {
        const int last = static_cast<std::uint8_t>(0xFFu << unused);
        const auto data = bytes({0x03, 0x02, unused, last});
        auto p = over(data);

        const auto b = p.bits();
        CHECK(b.has_value());
        if (!b) continue;
        CHECK(b->unused == static_cast<std::uint8_t>(unused));
        CHECK(b->bit_count() == static_cast<std::size_t>(8 - unused));
        CHECK(b->bit(static_cast<std::size_t>(7 - unused)));
        CHECK(!b->bit(static_cast<std::size_t>(8 - unused)));
        CHECK(p.at_end());
    }
}

// The count describes the last byte only, so low bits set in an earlier one are
// part of the value rather than a count that lies.
void the_count_describes_the_last_byte_only() {
    const auto data = bytes({0x03, 0x03, 0x04, 0xFF, 0xB0});
    auto p = over(data);

    const auto b = p.bits();
    CHECK(b.has_value());
    if (!b) return;
    CHECK(b->bit_count() == 12u);
    CHECK(b->bit(4));
    CHECK(b->bit(7));
    CHECK(p.at_end());
}

// A count that names bits the string does not have, or bits it has and does not
// zero, either describes nothing or gives one value a second encoding.
void a_dishonest_unused_bits_count_is_refused() {
    struct refusal {
        std::vector<std::uint8_t> encoding;
        error expected;
    };
    const refusal cases[] = {
        {bytes({0x03, 0x00}), error::missing_unused_bits},
        {bytes({0x03, 0x02, 0x08, 0x00}), error::unused_bits_out_of_range},
        {bytes({0x03, 0x02, 0xFF, 0x00}), error::unused_bits_out_of_range},
        {bytes({0x03, 0x01, 0x01}), error::unused_bits_without_content},
        {bytes({0x03, 0x01, 0x07}), error::unused_bits_without_content},
        {bytes({0x03, 0x02, 0x01, 0x01}), error::non_zero_unused_bits},
        {bytes({0x03, 0x02, 0x07, 0x7F}), error::non_zero_unused_bits},
        {bytes({0x03, 0x03, 0x04, 0x00, 0x0F}), error::non_zero_unused_bits},
    };

    for (const auto& c : cases) {
        auto p = over(c.encoding);
        CHECK(!p.bits().has_value());
        CHECK(p.failure() == c.expected);
    }
}

// A bit string is read out of an element, so the identifier and length rules
// are decided before the unused-bits byte is weighed: a fragmented one is
// refused as a form X.690 does not give the type, not as a bad count.
void a_bit_string_inherits_the_element_rules() {
    const auto fragmented = bytes({0x23, 0x06, 0x03, 0x01, 0x00, 0x03, 0x01, 0x00});
    auto p = over(fragmented);
    CHECK(!p.bits().has_value());
    CHECK(p.failure() == error::wrong_tag_form);

    const auto long_form = bytes({0x03, 0x81, 0x02, 0x00, 0xFF});
    auto q = over(long_form);
    CHECK(!q.bits().has_value());
    CHECK(q.failure() == error::non_minimal_length);

    const auto other_tag = bytes({0x04, 0x01, 0x00});
    auto r = over(other_tag);
    CHECK(!r.bits().has_value());
    CHECK(r.failure() == error::unexpected_tag);

    const auto counted_past_the_end = bytes({0x03, 0x04, 0x00, 0xFF});
    auto s = over(counted_past_the_end);
    CHECK(!s.bits().has_value());
    CHECK(s.failure() == error::truncated);
}

// A key usage leaves bits unused and a signature value does not: both turn up
// in the same certificate, read as children.
void bit_strings_read_as_children() {
    const auto data = bytes({0x30, 0x08, 0x03, 0x02, 0x07, 0x80, 0x03, 0x02, 0x00, 0xAB});
    auto p = over(data);

    const auto opened = p.sequence();
    CHECK(opened.has_value());
    if (!opened) return;

    auto children = *opened;
    const auto usage = children.bits();
    CHECK(usage.has_value());
    if (usage) {
        CHECK(usage->bit_count() == 1u);
        CHECK(usage->bit(0));
    }
    const auto value = children.bits();
    CHECK(value.has_value());
    if (value) {
        CHECK(value->bit_count() == 8u);
        CHECK(value->bytes == data.data() + 9);
    }
    CHECK(children.at_end());
    CHECK(p.at_end());
}

void every_bit_string_error_has_words() {
    for (auto e : {error::missing_unused_bits, error::unused_bits_out_of_range,
                   error::unused_bits_without_content, error::non_zero_unused_bits}) {
        CHECK(describe(e)[0] != '\0');
    }
}

}  // namespace

int main() {
    reads_a_bit_string();
    the_bits_are_numbered_from_the_first_byte();
    bit_reads_nothing_past_the_last_bit();
    an_empty_bit_string_has_no_bits();
    every_count_from_zero_to_seven_is_read();
    the_count_describes_the_last_byte_only();
    a_dishonest_unused_bits_count_is_refused();
    a_bit_string_inherits_the_element_rules();
    bit_strings_read_as_children();
    every_bit_string_error_has_words();
    return harness::report("derstrict bits");
}
