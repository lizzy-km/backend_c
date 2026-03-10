#pragma once

#include <optional>
#include <string>
#include <unordered_map>

#include "auth/jwt_service.hpp"
#include "auth/password_hasher.hpp"

namespace auth {

struct AuthTokens {
  std::string access_token;
  std::string refresh_token;
};

class AuthService {
 public:
  AuthService(PasswordHasher password_hasher, JwtService jwt_service);

  bool registerUser(const std::string& username, const std::string& password);
  std::optional<AuthTokens> login(const std::string& username, const std::string& password);
  std::optional<AuthTokens> refresh(const std::string& refresh_token);
  bool isRefreshTokenActive(const std::string& refresh_token) const;

 private:
  PasswordHasher password_hasher_;
  JwtService jwt_service_;
  std::unordered_map<std::string, std::string> users_;
  std::unordered_map<std::string, std::string> active_refresh_tokens_;
};

}  // namespace auth
