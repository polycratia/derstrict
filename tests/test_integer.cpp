// INTEGER and the big-integer view of it: DER's one shortest two's complement
// per value, and the magnitude of a negative value, which appears nowhere in
// the document because the document holds its complement.
#include "derstrict/derstrict.hpp"

#include <cstdint>
#include <initializer_list>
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

void reads_an_integer() {
    const auto data = integer_of({0x01});
    auto p = over(data);

    const auto number = p.integer();
    CHECK(number.has_value());
    if (!number) return;
    CHECK(number->bytes == data.data() + 2);  // a view into the document
    CHECK(number->size == 1u);
    CHECK(!number->negative());
    CHECK(!number->is_zero());
    CHECK(p.at_end());
}

// Zero is one content byte and has no magnitude bytes at all, so a buffer for
// it does not have to exist.
void zero_has_no_magnitude() {
    const auto data = integer_of({0x00});
    auto p = over(data);

    const auto number = p.integer();
    CHECK(number.has_value());
    if (!number) return;
    CHECK(number->is_zero());
    CHECK(!number->negative());
    CHECK(number->magnitude_size() == 0u);
    CHECK(number->magnitude_into(nullptr, 0));
}

// A non-negative value's magnitude is written down, so it is handed back where
// it lies — past the sign byte when there is one.
void a_non_negative_magnitude_is_read_in_place() {
    const auto padded = integer_of({0x00, 0x80});  // 128
    auto p = over(padded);
    const auto number = p.integer();
    CHECK(number.has_value());
    if (!number) return;
    CHECK(!number->negative());
    CHECK(number->magnitude() == padded.data() + 3);
    CHECK(number->magnitude_size() == 1u);
    std::uint8_t out[2] = {0xCC, 0xCC};
    CHECK(number->magnitude_into(out, sizeof(out)));
    CHECK(out[0] == 0x80);

    const auto bare = integer_of({0x7F});  // 127, with no sign byte to step over
    auto q = over(bare);
    const auto small = q.integer();
    CHECK(small.has_value());
    if (!small) return;
    CHECK(small->magnitude() == bare.data() + 2);
    CHECK(small->magnitude_size() == 1u);
}

// A negative value's magnitude has to be computed, and its width is not the
// width of the encoding: negation loses the top byte exactly when that byte is
// 0xFF and no carry out of the lower bytes reaches it.
void a_negative_magnitude_is_written_into_the_callers_buffer() {
    struct negated {
        std::vector<std::uint8_t> document;
        std::vector<std::uint8_t> magnitude;
    };
    const negated cases[] = {
        {integer_of({0xFF}), bytes({0x01})},              // -1
        {integer_of({0x80}), bytes({0x80})},              // -128
        {integer_of({0xFF, 0x01}), bytes({0xFF})},        // -255, one byte wide
        {integer_of({0xFF, 0x00}), bytes({0x01, 0x00})},  // -256, and still two
        {integer_of({0xFF, 0x7F}), bytes({0x81})},        // -129
        {integer_of({0x80, 0x00}), bytes({0x80, 0x00})},  // -32768
    };

    for (const auto& c : cases) {
        auto p = over(c.document);
        const auto number = p.integer();
        CHECK(number.has_value());
        if (!number) continue;
        CHECK(number->negative());
        CHECK(number->magnitude() == nullptr);
        CHECK(number->magnitude_size() == c.magnitude.size());

        std::vector<std::uint8_t> written(c.magnitude.size(), 0xCC);
        CHECK(number->magnitude_into(written.data(), written.size()));
        CHECK(written == c.magnitude);
        CHECK(p.at_end());
    }
}

// The library owns no memory, so a buffer that does not hold the magnitude is
// refused rather than filled part of the way.
void magnitude_into_refuses_a_buffer_that_is_too_small() {
    const auto data = integer_of({0xFF, 0x00});  // -256, two magnitude bytes
    auto p = over(data);
    const auto number = p.integer();
    CHECK(number.has_value());
    if (!number) return;

    std::uint8_t out[2] = {0xCC, 0xCC};
    CHECK(!number->magnitude_into(out, 1));
    CHECK(out[0] == 0xCC);
    CHECK(out[1] == 0xCC);
    CHECK(number->magnitude_into(out, sizeof(out)));
    CHECK(out[0] == 0x01);
    CHECK(out[1] == 0x00);
}

// A leading 0x00 is a sign byte only in front of a set top bit, and a leading
// 0xFF is sign extension only in front of a clear one. Anywhere else the byte
// gives one number a second encoding.
void an_integer_with_a_second_encoding_is_refused() {
    struct refusal {
        std::vector<std::uint8_t> document;
        error expected;
    };
    const refusal cases[] = {
        {integer_of({}), error::empty_integer},
        {integer_of({0x00, 0x01}), error::padded_integer},
        {integer_of({0x00, 0x7F}), error::padded_integer},
        {integer_of({0x00, 0x00, 0x80}), error::padded_integer},
        {integer_of({0xFF, 0x80}), error::sign_extended_integer},
        {integer_of({0xFF, 0xFF}), error::sign_extended_integer},
        {integer_of({0xFF, 0xFF, 0x01}), error::sign_extended_integer},
    };

    for (const auto& c : cases) {
        auto p = over(c.document);
        CHECK(!p.integer().has_value());
        CHECK(p.failure() == c.expected);
    }
}

// The byte in front of a set top bit is the sign, and the byte in front of a
// clear one is part of the value, so neither of these is padding.
void the_bytes_that_are_not_padding_are_read() {
    const auto sign_byte = integer_of({0x00, 0x80});
    auto p = over(sign_byte);
    CHECK(p.integer().has_value());

    const auto extended = integer_of({0xFF, 0x7F});
    auto q = over(extended);
    CHECK(q.integer().has_value());
}

void unsigned_integer_reads_what_it_can_hold() {
    const auto widest = integer_of({0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF});
    auto p = over(widest);
    CHECK(p.unsigned_integer() == 0xFFFFFFFFFFFFFFFFull);

    const auto top_bit = integer_of({0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
    auto q = over(top_bit);
    CHECK(q.unsigned_integer() == 0x8000000000000000ull);

    const auto zero = integer_of({0x00});
    auto r = over(zero);
    CHECK(r.unsigned_integer() == 0u);

    // Nine magnitude bytes: a well formed integer this result type cannot hold.
    const auto wider = integer_of({0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
    auto s = over(wider);
    CHECK(!s.unsigned_integer().has_value());
    CHECK(s.failure() == error::length_too_large);

    const auto below_zero = integer_of({0xFF});
    auto t = over(below_zero);
    CHECK(!t.unsigned_integer().has_value());
    CHECK(t.failure() == error::negative_integer);
}

// An integer is read out of an element, so the identifier and length rules are
// decided first: none of these reaches a content byte.
void an_integer_inherits_the_element_rules() {
    const auto long_form = bytes({0x02, 0x81, 0x01, 0x01});
    auto p = over(long_form);
    CHECK(!p.integer().has_value());
    CHECK(p.failure() == error::non_minimal_length);

    const auto constructed = bytes({0x22, 0x03, 0x02, 0x01, 0x01});
    auto q = over(constructed);
    CHECK(!q.integer().has_value());
    CHECK(q.failure() == error::wrong_tag_form);

    const auto other_tag = bytes({0x04, 0x01, 0x01});
    auto r = over(other_tag);
    CHECK(!r.integer().has_value());
    CHECK(r.failure() == error::unexpected_tag);

    const auto counted_past_the_end = bytes({0x02, 0x04, 0x01, 0x02});
    auto s = over(counted_past_the_end);
    CHECK(!s.integer().has_value());
    CHECK(s.failure() == error::truncated);
}

// A serial number is where a big integer actually turns up, and it is read as a
// child without being copied anywhere.
void an_integer_reads_as_a_child() {
    // SEQUENCE { INTEGER -255, INTEGER 1 }
    const auto data = bytes({0x30, 0x07, 0x02, 0x02, 0xFF, 0x01, 0x02, 0x01, 0x01});
    auto p = over(data);

    const auto opened = p.sequence();
    CHECK(opened.has_value());
    if (!opened) return;

    auto children = *opened;
    const auto serial = children.integer();
    CHECK(serial.has_value());
    if (serial) {
        CHECK(serial->bytes == data.data() + 4);
        CHECK(serial->negative());
        CHECK(serial->magnitude_size() == 1u);
    }
    CHECK(children.unsigned_integer() == 1u);
    CHECK(children.at_end());
    CHECK(p.at_end());
}

void every_integer_error_has_words() {
    for (auto e : {error::empty_integer, error::padded_integer, error::sign_extended_integer,
                   error::negative_integer, error::length_too_large}) {
        CHECK(describe(e)[0] != '\0');
    }
}

}  // namespace

int main() {
    reads_an_integer();
    zero_has_no_magnitude();
    a_non_negative_magnitude_is_read_in_place();
    a_negative_magnitude_is_written_into_the_callers_buffer();
    magnitude_into_refuses_a_buffer_that_is_too_small();
    an_integer_with_a_second_encoding_is_refused();
    the_bytes_that_are_not_padding_are_read();
    unsigned_integer_reads_what_it_can_hold();
    an_integer_inherits_the_element_rules();
    an_integer_reads_as_a_child();
    every_integer_error_has_words();
    return harness::report("derstrict integer");
}
