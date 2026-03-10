#pragma once

#include <chrono>
#include <optional>
#include <string>

#include <nlohmann/json.hpp>

namespace auth {

enum class TokenType { Access, Refresh };

struct JwtConfig {
  std::string private_key_path;
  std::string public_key_path;
  std::chrono::seconds access_ttl{std::chrono::minutes(15)};
  std::chrono::seconds refresh_ttl{std::chrono::hours(24 * 7)};
  std::string issuer{"auth_server"};
  std::string audience{"auth_clients"};
};

class JwtService {
 public:
  explicit JwtService(JwtConfig config);

  std::string issueToken(const std::string& subject, TokenType token_type) const;
  std::optional<nlohmann::json> validateToken(const std::string& token, TokenType expected_type) const;

 private:
  JwtConfig config_;
  std::string private_key_pem_;
  std::string public_key_pem_;

  std::string sign(const std::string& signing_input) const;
  bool verifySignature(const std::string& signing_input, const std::string& signature) const;
};

}  // namespace auth
