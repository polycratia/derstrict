// Edge cases of the four readers added last: the identifier octet decided on
// the byte it is written in, a universal number held to the one form X.680
// gives it, an INTEGER's magnitude for either sign, and a BIT STRING's
// unused-bits count at every value the byte can take.
#include "derstrict/derstrict.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <initializer_list>
#include <optional>
#include <vector>

#include "harness.hpp"

using namespace derstrict;

namespace {

std::vector<std::uint8_t> bytes(std::initializer_list<int> values) {
    return std::vector<std::uint8_t>(values.begin(), values.end());
}

// The content of an integer in the shortest header that carries it.
std::vector<std::uint8_t> integer_of(std::initializer_list<int> content) {
    std::vector<std::uint8_t> out{0x02, static_cast<std::uint8_t>(content.size())};
    for (const int value : content) out.push_back(static_cast<std::uint8_t>(value));
    return out;
}

parser over(const std::vector<std::uint8_t>& data) { return parser{data.data(), data.size()}; }

// Every byte an element can open with, read as an empty element. Two rules
// decide all 256 of them and nothing else does: the high-tag-number form is
// refused, and a universal number is held to the form X.680 gives it. What is
// left is taken apart into class, form and number exactly as written.
void every_identifier_octet_is_decided_on_the_byte() {
    for (int value = 0x00; value <= 0xFF; ++value) {
        const auto raw_tag = static_cast<std::uint8_t>(value);
        const auto data = bytes({value, 0x00});
        auto p = over(data);
        const auto e = p.next();

        const std::uint8_t number = raw_tag & 0x1F;
        const bool constructed = (raw_tag & 0x20) != 0;
        const bool universal = (raw_tag & 0xC0) == 0;
        std::optional<bool> one_form;
        if (universal) one_form = universal_form(number);

        if (number == 0x1F) {
            CHECK(!e.has_value());
            CHECK(p.failure() == error::unexpected_tag);
        } else if (one_form && *one_form != constructed) {
            CHECK(!e.has_value());
            CHECK(p.failure() == error::wrong_tag_form);
        } else {
            CHECK(e.has_value());
            if (!e) {
                std::printf("    tag %02X: %s\n", raw_tag, describe(p.failure()));
                continue;
            }
            CHECK(e->raw_tag == raw_tag);
            CHECK(e->number() == number);
            CHECK(e->constructed() == constructed);
            CHECK(e->universal() == universal);
            CHECK(e->element_class() == static_cast<tag_class>(raw_tag & 0xC0));
            CHECK(e->length == 0u);
            CHECK(e->header == 2u);
            CHECK(e->encoded_size() == 2u);
            CHECK(e->encoding() == data.data());
            CHECK(p.at_end());
        }
    }
}

// The form rule is the table in the header and not a guess about what a number
// probably is: a number X.680 assigns a constructed type to is refused in the
// primitive form as readily as the other way round, and a number it assigns no
// type to keeps whichever form it was written in.
void the_forms_x680_fixes_are_the_ones_refused() {
    struct form {
        const char* what;
        int raw_tag;
        error expected;
    };
    const form cases[] = {
        {"a primitive EXTERNAL", 0x08, error::wrong_tag_form},
        {"a constructed EXTERNAL", 0x28, error::none},
        {"a primitive EMBEDDED PDV", 0x0B, error::wrong_tag_form},
        {"a constructed EMBEDDED PDV", 0x2B, error::none},
        {"a primitive RELATIVE-OID", 0x0D, error::none},
        {"a constructed RELATIVE-OID", 0x2D, error::wrong_tag_form},
        {"a primitive CHARACTER STRING", 0x1D, error::wrong_tag_form},
        {"a constructed CHARACTER STRING", 0x3D, error::none},
        {"a primitive BMPString", 0x1E, error::none},
        {"a constructed BMPString", 0x3E, error::wrong_tag_form},
        {"a primitive SET", 0x11, error::wrong_tag_form},
        {"a constructed SET", 0x31, error::none},
        {"a number X.680 assigns no type", 0x0F, error::none},
        {"that number in the other form", 0x2F, error::none},
        {"the high-tag-number form", 0x1F, error::unexpected_tag},
        {"the high-tag-number form, constructed", 0x3F, error::unexpected_tag},
        {"the high-tag-number form of another class", 0xBF, error::unexpected_tag},
    };

    for (const auto& c : cases) {
        const auto data = bytes({c.raw_tag, 0x00});
        auto p = over(data);
        CHECK(p.next().has_value() == (c.expected == error::none));
        CHECK(p.failure() == c.expected);
        if (p.failure() != c.expected) {
            std::printf("    %s: %s\n", c.what, describe(p.failure()));
        }
    }
}

// Both identifier rules are settled on the first byte, before a length byte is
// read at all, so the refusal names the tag and not whatever the length would
// have been refused for.
void the_identifier_octet_is_weighed_before_the_length() {
    struct refusal {
        std::vector<std::uint8_t> encoding;
        error expected;
    };
    const refusal cases[] = {
        {bytes({0x1F, 0x80}), error::unexpected_tag},
        {bytes({0x3F, 0x81, 0x00}), error::unexpected_tag},
        {bytes({0x1F}), error::unexpected_tag},
        {bytes({0x22, 0x80}), error::wrong_tag_form},
        {bytes({0x10, 0xFF}), error::wrong_tag_form},
        {bytes({0x24, 0x81, 0x01, 0x00}), error::wrong_tag_form},
        {bytes({0x22}), error::wrong_tag_form},
        // A byte that passes both rules still has to be followed by a length.
        {bytes({0x02}), error::truncated},
        {bytes({0x30}), error::truncated},
    };

    for (const auto& c : cases) {
        auto p = over(c.encoding);
        CHECK(!p.next().has_value());
        CHECK(p.failure() == c.expected);
    }

    const std::vector<std::uint8_t> nothing;
    auto p = over(nothing);
    CHECK(!p.next().has_value());
    CHECK(p.failure() == error::truncated);

    // A span the caller described but did not provide is an empty one.
    parser absent{nullptr, 8};
    CHECK(!absent.next().has_value());
    CHECK(absent.failure() == error::truncated);
}

// How wide |value| is has nothing to do with how wide the encoding is. A
// non-negative value loses the sign byte it may carry; a negative one loses its
// top byte exactly when that byte is 0xFF and no carry out of the lower bytes
// ever reaches it, which is a question about every byte below it rather than
// about the next one.
void a_magnitude_is_as_wide_as_the_value_not_the_encoding() {
    struct sized {
        std::vector<std::uint8_t> document;
        bool negative;
        std::vector<std::uint8_t> magnitude;
    };
    const sized cases[] = {
        {integer_of({0x00}), false, {}},                                    // 0
        {integer_of({0x7F}), false, bytes({0x7F})},                         // 127
        {integer_of({0x00, 0x80}), false, bytes({0x80})},                   // 128
        {integer_of({0x7F, 0xFF}), false, bytes({0x7F, 0xFF})},             // 32767
        {integer_of({0x00, 0xFF, 0xFF}), false, bytes({0xFF, 0xFF})},       // 65535
        {integer_of({0xFF}), true, bytes({0x01})},                          // -1
        {integer_of({0x80}), true, bytes({0x80})},                          // -128
        {integer_of({0xFF, 0x7F}), true, bytes({0x81})},                    // -129
        {integer_of({0xFF, 0x01}), true, bytes({0xFF})},                    // -255
        {integer_of({0xFF, 0x00}), true, bytes({0x01, 0x00})},              // -256
        {integer_of({0xFF, 0x00, 0x01}), true, bytes({0xFF, 0xFF})},        // -65535
        {integer_of({0xFF, 0x00, 0x00}), true, bytes({0x01, 0x00, 0x00})},  // -65536
        // The carry has two zero bytes to cross before it reaches the top one.
        {integer_of({0xFF, 0x00, 0x00, 0x01}), true, bytes({0xFF, 0xFF, 0xFF})},
        {integer_of({0x80, 0x00, 0x00}), true, bytes({0x80, 0x00, 0x00})},
    };

    for (const auto& c : cases) {
        auto p = over(c.document);
        const auto number = p.integer();
        CHECK(number.has_value());
        if (!number) continue;
        CHECK(number->negative() == c.negative);
        CHECK(number->magnitude_size() == c.magnitude.size());
        // A non-negative value's magnitude is in the document, past the sign
        // byte where there is one; a negative value's is not there at all.
        CHECK((number->magnitude() == nullptr) == c.negative);
        if (!c.negative) {
            CHECK(number->magnitude() == number->bytes + (number->size - c.magnitude.size()));
        }

        std::vector<std::uint8_t> written(c.magnitude.size(), 0xCC);
        CHECK(number->magnitude_into(written.data(), written.size()));
        CHECK(written == c.magnitude);
        CHECK(p.at_end());
    }
}

// The buffer is the caller's: only the bytes of the value are written into it,
// a buffer that cannot hold them is refused rather than filled part of the way,
// and zero needs no buffer at all.
void magnitude_into_writes_only_what_the_value_needs() {
    const auto data = integer_of({0xFF, 0x01});  // -255: one magnitude byte, two encoded
    auto p = over(data);
    const auto number = p.integer();
    CHECK(number.has_value());
    if (!number) return;
    CHECK(number->magnitude_size() == 1u);

    std::uint8_t out[4] = {0xCC, 0xCC, 0xCC, 0xCC};
    CHECK(number->magnitude_into(out, sizeof(out)));
    CHECK(out[0] == 0xFF);
    CHECK(out[1] == 0xCC);
    CHECK(out[2] == 0xCC);
    CHECK(out[3] == 0xCC);
    // Room enough and nowhere to put the byte is still nowhere.
    CHECK(!number->magnitude_into(nullptr, 1));
    CHECK(!number->magnitude_into(nullptr, 64));

    const auto zero = integer_of({0x00});
    auto q = over(zero);
    const auto nothing = q.integer();
    CHECK(nothing.has_value());
    if (!nothing) return;
    CHECK(nothing->is_zero());
    CHECK(nothing->magnitude_size() == 0u);
    CHECK(nothing->magnitude_into(nullptr, 0));
    CHECK(nothing->magnitude_into(out, 0));
    CHECK(out[0] == 0xFF);  // untouched
}

// The width that matters is the magnitude's and not the encoding's: eight bytes
// of value behind a sign byte are nine bytes of document and still fit.
void unsigned_integer_stops_at_the_width_it_can_hold() {
    const auto eight = integer_of({0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF});
    auto p = over(eight);
    CHECK(p.unsigned_integer() == 0x7FFFFFFFFFFFFFFFull);

    const auto nine = integer_of({0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
    auto q = over(nine);
    CHECK(!q.unsigned_integer().has_value());
    CHECK(q.failure() == error::length_too_large);

    // The encoding rules are decided first, so a padded integer is refused as
    // one rather than measured.
    const auto padded = integer_of({0x00, 0x01});
    auto r = over(padded);
    CHECK(!r.unsigned_integer().has_value());
    CHECK(r.failure() == error::padded_integer);

    const auto below_zero = integer_of({0x80, 0x00});
    auto s = over(below_zero);
    CHECK(!s.unsigned_integer().has_value());
    CHECK(s.failure() == error::negative_integer);
}

// A refused integer leaves the walk where it stopped: nothing after it is read,
// and the answer stays the first one.
void a_refused_integer_stops_the_walk() {
    // SEQUENCE { INTEGER (no content), INTEGER 1 }
    const auto data = bytes({0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01});
    auto p = over(data);

    const auto opened = p.sequence();
    CHECK(opened.has_value());
    if (!opened) return;

    auto children = *opened;
    CHECK(!children.integer().has_value());
    CHECK(children.failure() == error::empty_integer);
    CHECK(children.remaining() == 0u);
    CHECK(!children.more());
    CHECK(!children.next().has_value());
    CHECK(children.failure() == error::empty_integer);
    CHECK(!children.at_end());
}

// The count names the last bit of the value and the first bit that has to be
// zero, so each of its eight values is checked at both of them.
void every_unused_count_decides_where_the_value_ends() {
    for (int unused = 0; unused <= 7; ++unused) {
        const int last = 1 << unused;  // the lowest bit the count still leaves in use
        const auto data = bytes({0x03, 0x02, unused, last});
        auto p = over(data);

        const auto b = p.bits();
        CHECK(b.has_value());
        if (!b) continue;
        CHECK(b->size == 1u);
        CHECK(b->unused == static_cast<std::uint8_t>(unused));
        CHECK(b->bit_count() == static_cast<std::size_t>(8 - unused));
        CHECK(b->bit(static_cast<std::size_t>(7 - unused)));
        CHECK(!b->bit(static_cast<std::size_t>(8 - unused)));
        CHECK(p.at_end());
    }

    for (int unused = 1; unused <= 7; ++unused) {
        const int last = 1 << (unused - 1);  // the highest bit the count calls unused
        const auto data = bytes({0x03, 0x02, unused, last});
        auto p = over(data);
        CHECK(!p.bits().has_value());
        CHECK(p.failure() == error::non_zero_unused_bits);
    }
}

// A count of eight or more names a byte that would not be there, and that is
// decided on the count itself — before whether there is a last byte for it to
// describe is weighed at all.
void a_count_above_seven_is_refused_before_the_content_is_counted() {
    const auto without_content = bytes({0x03, 0x01, 0x08});
    auto p = over(without_content);
    CHECK(!p.bits().has_value());
    CHECK(p.failure() == error::unused_bits_out_of_range);

    const auto widest = bytes({0x03, 0x01, 0xFF});
    auto q = over(widest);
    CHECK(!q.bits().has_value());
    CHECK(q.failure() == error::unused_bits_out_of_range);

    const auto with_content = bytes({0x03, 0x02, 0x08, 0x00});
    auto r = over(with_content);
    CHECK(!r.bits().has_value());
    CHECK(r.failure() == error::unused_bits_out_of_range);
}

// An empty bit string is the one case with no byte for the count to count in,
// so zero is the only count it can carry — which is also what keeps
// bit_count() from running below zero on a string that has no bytes.
void an_empty_bit_string_takes_no_count_but_zero() {
    const auto data = bytes({0x03, 0x01, 0x00});
    auto p = over(data);
    const auto b = p.bits();
    CHECK(b.has_value());
    if (b) {
        CHECK(b->empty());
        CHECK(b->size == 0u);
        CHECK(b->bit_count() == 0u);
        CHECK(!b->bit(0));
        CHECK(p.at_end());
    }

    for (int unused = 1; unused <= 7; ++unused) {
        const auto refused = bytes({0x03, 0x01, unused});
        auto q = over(refused);
        CHECK(!q.bits().has_value());
        CHECK(q.failure() == error::unused_bits_without_content);
    }

    // No content byte at all has not even said how many bits are unused.
    const auto silent = bytes({0x03, 0x00});
    auto r = over(silent);
    CHECK(!r.bits().has_value());
    CHECK(r.failure() == error::missing_unused_bits);
}

// The count rides on the last byte of a long string, so the bytes before it are
// the value whatever bits they hold.
void the_count_is_weighed_on_the_last_byte_of_a_long_string() {
    const auto data = bytes({0x03, 0x03, 0x07, 0xFF, 0x80});
    auto p = over(data);

    const auto b = p.bits();
    CHECK(b.has_value());
    if (!b) return;
    CHECK(b->bytes == data.data() + 3);
    CHECK(b->size == 2u);
    CHECK(b->unused == 7u);
    CHECK(b->bit_count() == 9u);
    CHECK(b->bit(0));
    CHECK(b->bit(7));
    CHECK(b->bit(8));
    CHECK(!b->bit(9));
    CHECK(p.at_end());

    // The same string with the one bit the count calls unused set.
    const auto dishonest = bytes({0x03, 0x03, 0x07, 0xFF, 0xC0});
    auto q = over(dishonest);
    CHECK(!q.bits().has_value());
    CHECK(q.failure() == error::non_zero_unused_bits);
}

}  // namespace

int main() {
    every_identifier_octet_is_decided_on_the_byte();
    the_forms_x680_fixes_are_the_ones_refused();
    the_identifier_octet_is_weighed_before_the_length();
    a_magnitude_is_as_wide_as_the_value_not_the_encoding();
    magnitude_into_writes_only_what_the_value_needs();
    unsigned_integer_stops_at_the_width_it_can_hold();
    a_refused_integer_stops_the_walk();
    every_unused_count_decides_where_the_value_ends();
    a_count_above_seven_is_refused_before_the_content_is_counted();
    an_empty_bit_string_takes_no_count_but_zero();
    the_count_is_weighed_on_the_last_byte_of_a_long_string();
    return harness::report("derstrict edges");
}
