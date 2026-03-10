#include "auth/jwt_service.hpp"

#include "auth/base64url.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

#include <ctime>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <vector>

namespace {
std::string readFile(const std::string& path) {
  std::ifstream file(path);
  if (!file.is_open()) {
    throw std::runtime_error("Unable to open key file: " + path);
  }
  std::stringstream buffer;
  buffer << file.rdbuf();
  return buffer.str();
}

std::string randomHex(std::size_t bytes) {
  std::string out(bytes * 2, '\0');
  std::vector<unsigned char> buf(bytes);
  if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1) {
    throw std::runtime_error("Failed generating random token id");
  }
  constexpr char hex[] = "0123456789abcdef";
  for (std::size_t i = 0; i < buf.size(); ++i) {
    out[2 * i] = hex[(buf[i] >> 4) & 0xF];
    out[2 * i + 1] = hex[buf[i] & 0xF];
  }
  return out;
}

std::vector<std::string> split(const std::string& s, char delimiter) {
  std::vector<std::string> parts;
  std::stringstream ss(s);
  std::string item;
  while (std::getline(ss, item, delimiter)) {
    parts.push_back(item);
  }
  return parts;
}
}  // namespace

namespace auth {

JwtService::JwtService(JwtConfig config)
    : config_(std::move(config)),
      private_key_pem_(readFile(config_.private_key_path)),
      public_key_pem_(readFile(config_.public_key_path)) {}

std::string JwtService::issueToken(const std::string& subject, TokenType token_type) const {
  const auto now = std::time(nullptr);
  const auto exp = now + ((token_type == TokenType::Access) ? config_.access_ttl.count() : config_.refresh_ttl.count());

  nlohmann::json header = {
      {"alg", "RS256"},
      {"typ", "JWT"},
  };

  nlohmann::json payload = {
      {"sub", subject},
      {"iss", config_.issuer},
      {"aud", config_.audience},
      {"iat", now},
      {"exp", exp},
      {"token_type", token_type == TokenType::Access ? "access" : "refresh"},
      {"jti", randomHex(12)},
  };

  const auto encoded_header = base64UrlEncode(header.dump());
  const auto encoded_payload = base64UrlEncode(payload.dump());
  const auto signing_input = encoded_header + "." + encoded_payload;
  const auto signature = base64UrlEncode(sign(signing_input));
  return signing_input + "." + signature;
}

std::optional<nlohmann::json> JwtService::validateToken(const std::string& token, TokenType expected_type) const {
  const auto parts = split(token, '.');
  if (parts.size() != 3) {
    return std::nullopt;
  }

  const auto signing_input = parts[0] + "." + parts[1];
  if (!verifySignature(signing_input, base64UrlDecode(parts[2]))) {
    return std::nullopt;
  }

  const auto payload_raw = base64UrlDecode(parts[1]);
  const auto payload = nlohmann::json::parse(payload_raw, nullptr, false);
  if (payload.is_discarded()) {
    return std::nullopt;
  }

  const auto now = std::time(nullptr);
  if (payload.value("iss", "") != config_.issuer ||
      payload.value("aud", "") != config_.audience ||
      payload.value("exp", 0L) <= now ||
      payload.value("token_type", "") != (expected_type == TokenType::Access ? "access" : "refresh")) {
    return std::nullopt;
  }

  return payload;
}

std::string JwtService::sign(const std::string& signing_input) const {
  BIO* bio = BIO_new_mem_buf(private_key_pem_.data(), static_cast<int>(private_key_pem_.size()));
  EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
  if (!pkey) {
    BIO_free(bio);
    throw std::runtime_error("Failed to read private key");
  }

  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  if (!ctx || EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, pkey) != 1 ||
      EVP_DigestSignUpdate(ctx, signing_input.data(), signing_input.size()) != 1) {
    EVP_PKEY_free(pkey);
    BIO_free(bio);
    EVP_MD_CTX_free(ctx);
    throw std::runtime_error("Failed to initialize signing");
  }

  size_t sig_len = 0;
  EVP_DigestSignFinal(ctx, nullptr, &sig_len);
  std::string signature(sig_len, '\0');
  if (EVP_DigestSignFinal(ctx, reinterpret_cast<unsigned char*>(signature.data()), &sig_len) != 1) {
    EVP_PKEY_free(pkey);
    BIO_free(bio);
    EVP_MD_CTX_free(ctx);
    throw std::runtime_error("Failed to finalize signature");
  }
  signature.resize(sig_len);

  EVP_PKEY_free(pkey);
  BIO_free(bio);
  EVP_MD_CTX_free(ctx);
  return signature;
}

bool JwtService::verifySignature(const std::string& signing_input, const std::string& signature) const {
  BIO* bio = BIO_new_mem_buf(public_key_pem_.data(), static_cast<int>(public_key_pem_.size()));
  EVP_PKEY* pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
  if (!pkey) {
    BIO_free(bio);
    return false;
  }

  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  const bool ok = ctx &&
                  EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, pkey) == 1 &&
                  EVP_DigestVerifyUpdate(ctx, signing_input.data(), signing_input.size()) == 1 &&
                  EVP_DigestVerifyFinal(ctx,
                                        reinterpret_cast<const unsigned char*>(signature.data()),
                                        signature.size()) == 1;

  EVP_PKEY_free(pkey);
  BIO_free(bio);
  EVP_MD_CTX_free(ctx);
  return ok;
}

}  // namespace auth
