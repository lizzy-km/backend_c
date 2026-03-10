#include <gtest/gtest.h>

#include <chrono>
#include <thread>

#include "auth/jwt_service.hpp"

namespace {
auth::JwtConfig testConfig(std::chrono::seconds access_ttl = std::chrono::minutes(15)) {
  auth::JwtConfig cfg;
  cfg.private_key_path = "../certs/jwt_private.pem";
  cfg.public_key_path = "../certs/jwt_public.pem";
  cfg.access_ttl = access_ttl;
  return cfg;
}
}  // namespace

TEST(JwtServiceTest, AccessTokenValidates) {
  auth::JwtService jwt(testConfig());
  const auto token = jwt.issueToken("alice", auth::TokenType::Access);

  const auto payload = jwt.validateToken(token, auth::TokenType::Access);
  ASSERT_TRUE(payload.has_value());
  EXPECT_EQ(payload->value("sub", ""), "alice");
}

TEST(JwtServiceTest, TokenTypeMustMatch) {
  auth::JwtService jwt(testConfig());
  const auto token = jwt.issueToken("alice", auth::TokenType::Refresh);

  EXPECT_FALSE(jwt.validateToken(token, auth::TokenType::Access).has_value());
}

TEST(JwtServiceTest, ExpiredTokenRejected) {
  auth::JwtService jwt(testConfig(std::chrono::seconds(1)));
  const auto token = jwt.issueToken("alice", auth::TokenType::Access);
  std::this_thread::sleep_for(std::chrono::seconds(2));

  EXPECT_FALSE(jwt.validateToken(token, auth::TokenType::Access).has_value());
}
