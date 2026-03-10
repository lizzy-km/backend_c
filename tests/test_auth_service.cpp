#include <gtest/gtest.h>

#include "auth/auth_service.hpp"

namespace {
auth::AuthService buildService() {
  auth::JwtConfig cfg;
  cfg.private_key_path = "../certs/jwt_private.pem";
  cfg.public_key_path = "../certs/jwt_public.pem";
  return auth::AuthService(auth::PasswordHasher{}, auth::JwtService(cfg));
}
}  // namespace

TEST(AuthServiceTest, RegisterAndLogin) {
  auto service = buildService();
  EXPECT_TRUE(service.registerUser("alice", "password1"));
  EXPECT_FALSE(service.registerUser("alice", "password1"));

  const auto tokens = service.login("alice", "password1");
  ASSERT_TRUE(tokens.has_value());
  EXPECT_TRUE(service.isRefreshTokenActive(tokens->refresh_token));
}

TEST(AuthServiceTest, LoginFailsForWrongPassword) {
  auto service = buildService();
  ASSERT_TRUE(service.registerUser("alice", "password1"));

  EXPECT_FALSE(service.login("alice", "wrong").has_value());
}

TEST(AuthServiceTest, RefreshRotatesToken) {
  auto service = buildService();
  ASSERT_TRUE(service.registerUser("alice", "password1"));
  const auto login_tokens = service.login("alice", "password1");
  ASSERT_TRUE(login_tokens.has_value());

  const auto refreshed = service.refresh(login_tokens->refresh_token);
  ASSERT_TRUE(refreshed.has_value());
  EXPECT_FALSE(service.isRefreshTokenActive(login_tokens->refresh_token));
  EXPECT_TRUE(service.isRefreshTokenActive(refreshed->refresh_token));
}
