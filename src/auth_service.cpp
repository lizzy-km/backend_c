#include "auth/auth_service.hpp"

namespace auth {

AuthService::AuthService(PasswordHasher password_hasher, JwtService jwt_service)
    : password_hasher_(std::move(password_hasher)), jwt_service_(std::move(jwt_service)) {}

bool AuthService::registerUser(const std::string& username, const std::string& password) {
  if (users_.contains(username)) {
    return false;
  }
  users_[username] = password_hasher_.hash(password);
  return true;
}

std::optional<AuthTokens> AuthService::login(const std::string& username, const std::string& password) {
  const auto it = users_.find(username);
  if (it == users_.end() || !password_hasher_.verify(password, it->second)) {
    return std::nullopt;
  }

  AuthTokens tokens{
      .access_token = jwt_service_.issueToken(username, TokenType::Access),
      .refresh_token = jwt_service_.issueToken(username, TokenType::Refresh),
  };
  active_refresh_tokens_[tokens.refresh_token] = username;
  return tokens;
}

std::optional<AuthTokens> AuthService::refresh(const std::string& refresh_token) {
  const auto payload = jwt_service_.validateToken(refresh_token, TokenType::Refresh);
  if (!payload || !active_refresh_tokens_.contains(refresh_token)) {
    return std::nullopt;
  }

  const auto username = payload->value("sub", "");
  AuthTokens tokens{
      .access_token = jwt_service_.issueToken(username, TokenType::Access),
      .refresh_token = jwt_service_.issueToken(username, TokenType::Refresh),
  };
  active_refresh_tokens_.erase(refresh_token);
  active_refresh_tokens_[tokens.refresh_token] = username;
  return tokens;
}

bool AuthService::isRefreshTokenActive(const std::string& refresh_token) const {
  return active_refresh_tokens_.contains(refresh_token);
}

}  // namespace auth
