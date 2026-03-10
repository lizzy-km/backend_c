#include "auth/base64url.hpp"

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/evp.h>

#include <stdexcept>

namespace auth {

std::string base64UrlEncode(const std::string& input) {
  const auto encoded_len = 4 * ((input.size() + 2) / 3);
  std::string output(encoded_len, '\0');
  const auto len = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(output.data()),
                                   reinterpret_cast<const unsigned char*>(input.data()),
                                   static_cast<int>(input.size()));
  output.resize(len);

  for (char& c : output) {
    if (c == '+') {
      c = '-';
    } else if (c == '/') {
      c = '_';
    }
  }

  while (!output.empty() && output.back() == '=') {
    output.pop_back();
  }

  return output;
}

std::string base64UrlDecode(const std::string& input) {
  std::string b64 = input;
  for (char& c : b64) {
    if (c == '-') {
      c = '+';
    } else if (c == '_') {
      c = '/';
    }
  }
  while (b64.size() % 4 != 0) {
    b64.push_back('=');
  }

  std::string output((b64.size() * 3) / 4, '\0');
  const auto len = EVP_DecodeBlock(reinterpret_cast<unsigned char*>(output.data()),
                                   reinterpret_cast<const unsigned char*>(b64.data()),
                                   static_cast<int>(b64.size()));
  if (len < 0) {
    throw std::runtime_error("Invalid base64url input");
  }

  std::size_t padding = 0;
  if (!b64.empty() && b64.back() == '=') {
    padding++;
    if (b64.size() > 1 && b64[b64.size() - 2] == '=') {
      padding++;
    }
  }

  output.resize(len - padding);
  return output;
}

}  // namespace auth
