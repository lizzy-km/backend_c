#pragma once

#include <string>

namespace auth {
std::string base64UrlEncode(const std::string& input);
std::string base64UrlDecode(const std::string& input);
}  // namespace auth
