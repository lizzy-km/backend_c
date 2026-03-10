#include <gtest/gtest.h>

#include "auth/base64url.hpp"

TEST(Base64UrlTest, RoundTripWorks) {
  const std::string raw = "hello+/=world";
  const auto encoded = auth::base64UrlEncode(raw);
  const auto decoded = auth::base64UrlDecode(encoded);

  EXPECT_EQ(decoded, raw);
  EXPECT_EQ(encoded.find('+'), std::string::npos);
  EXPECT_EQ(encoded.find('/'), std::string::npos);
}
