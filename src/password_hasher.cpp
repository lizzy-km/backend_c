#include "auth/password_hasher.hpp"

#include <argon2.h>
#include <openssl/rand.h>

#include <array>
#include <cstring>
#include <stdexcept>

namespace {
constexpr uint32_t kIterations = 3;
constexpr uint32_t kMemoryCost = 1 << 16;
constexpr uint32_t kParallelism = 1;
constexpr std::size_t kSaltLength = 16;
constexpr std::size_t kHashLength = 32;
}  // namespace

namespace auth {

std::string PasswordHasher::hash(const std::string& password) const {
  std::array<unsigned char, kSaltLength> salt{};
  if (RAND_bytes(salt.data(), static_cast<int>(salt.size())) != 1) {
    throw std::runtime_error("Failed to generate random salt");
  }

  const auto encoded_len = argon2_encodedlen(kIterations, kMemoryCost, kParallelism,
                                             static_cast<uint32_t>(salt.size()),
                                             static_cast<uint32_t>(kHashLength), Argon2_id);
  std::string encoded(encoded_len + 1, '\0');
  const int rc = argon2id_hash_encoded(kIterations, kMemoryCost, kParallelism,
                                       password.data(), password.size(),
                                       salt.data(), salt.size(),
                                       kHashLength,
                                       encoded.data(), encoded.size());
  if (rc != ARGON2_OK) {
    throw std::runtime_error(argon2_error_message(rc));
  }

  encoded.resize(std::strlen(encoded.c_str()));
  return encoded;
}

bool PasswordHasher::verify(const std::string& password, const std::string& encoded_hash) const {
  return argon2id_verify(encoded_hash.c_str(), password.c_str(), password.size()) == ARGON2_OK;
}

}  // namespace auth
