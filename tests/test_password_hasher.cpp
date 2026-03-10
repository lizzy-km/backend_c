#include <gtest/gtest.h>

#include "auth/password_hasher.hpp"

TEST(PasswordHasherTest, HashAndVerify) {
  auth::PasswordHasher hasher;
  const auto hash = hasher.hash("strong-password");

  EXPECT_TRUE(hasher.verify("strong-password", hash));
  EXPECT_FALSE(hasher.verify("wrong-password", hash));
}
