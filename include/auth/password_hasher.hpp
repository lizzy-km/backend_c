#pragma once

#include <string>

namespace auth {
class PasswordHasher {
 public:
  std::string hash(const std::string& password) const;
  bool verify(const std::string& password, const std::string& encoded_hash) const;
};
}  // namespace auth
