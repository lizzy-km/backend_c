#include <httplib.h>

#include <cstdlib>
#include <iostream>

#include "auth/auth_service.hpp"

using nlohmann::json;

namespace {
std::string getEnv(const char* key, const std::string& fallback) {
  const char* value = std::getenv(key);
  return value ? std::string(value) : fallback;
}

json parseJsonBody(const httplib::Request& req) {
  auto data = json::parse(req.body, nullptr, false);
  if (data.is_discarded()) {
    return json{};
  }
  return data;
}
}  // namespace

int main() {
  const auth::JwtConfig config{
      .private_key_path = getEnv("JWT_PRIVATE_KEY", "certs/jwt_private.pem"),
      .public_key_path = getEnv("JWT_PUBLIC_KEY", "certs/jwt_public.pem"),
  };

  auth::JwtService jwt_service(config);
  auth::AuthService auth_service(auth::PasswordHasher{}, auth::JwtService(config));

  const auto tls_cert = getEnv("TLS_CERT", "certs/server.crt");
  const auto tls_key = getEnv("TLS_KEY", "certs/server.key");
  httplib::SSLServer server(tls_cert.c_str(), tls_key.c_str());
  if (!server.is_valid()) {
    std::cerr << "Failed to start HTTPS server. Check TLS cert/key paths.\n";
    return 1;
  }

  server.set_pre_routing_handler([&](const httplib::Request& req, httplib::Response& res) {
    if (req.path != "/api/protected") {
      return httplib::Server::HandlerResponse::Unhandled;
    }

    const auto auth_header = req.get_header_value("Authorization");
    const std::string prefix = "Bearer ";
    if (auth_header.rfind(prefix, 0) != 0) {
      res.status = 401;
      res.set_content(R"({"error":"missing bearer token"})", "application/json");
      return httplib::Server::HandlerResponse::Handled;
    }

    const auto token = auth_header.substr(prefix.size());
    const auto payload = jwt_service.validateToken(token, auth::TokenType::Access);
    if (!payload) {
      res.status = 401;
      res.set_content(R"({"error":"invalid access token"})", "application/json");
      return httplib::Server::HandlerResponse::Handled;
    }

    return httplib::Server::HandlerResponse::Unhandled;
  });

  server.Post("/api/register", [&](const httplib::Request& req, httplib::Response& res) {
    const auto body = parseJsonBody(req);
    const auto username = body.value("username", "");
    const auto password = body.value("password", "");
    if (username.empty() || password.empty()) {
      res.status = 400;
      res.set_content(R"({"error":"username and password are required"})", "application/json");
      return;
    }

    if (!auth_service.registerUser(username, password)) {
      res.status = 409;
      res.set_content(R"({"error":"user already exists"})", "application/json");
      return;
    }

    res.status = 201;
    res.set_content(R"({"message":"user registered"})", "application/json");
  });

  server.Post("/api/login", [&](const httplib::Request& req, httplib::Response& res) {
    const auto body = parseJsonBody(req);
    const auto tokens = auth_service.login(body.value("username", ""), body.value("password", ""));
    if (!tokens) {
      res.status = 401;
      res.set_content(R"({"error":"invalid credentials"})", "application/json");
      return;
    }

    res.set_content(json{{"access_token", tokens->access_token}, {"refresh_token", tokens->refresh_token}}.dump(),
                    "application/json");
  });

  server.Post("/api/refresh", [&](const httplib::Request& req, httplib::Response& res) {
    const auto body = parseJsonBody(req);
    const auto tokens = auth_service.refresh(body.value("refresh_token", ""));
    if (!tokens) {
      res.status = 401;
      res.set_content(R"({"error":"invalid refresh token"})", "application/json");
      return;
    }

    res.set_content(json{{"access_token", tokens->access_token}, {"refresh_token", tokens->refresh_token}}.dump(),
                    "application/json");
  });

  server.Get("/api/protected", [&](const httplib::Request&, httplib::Response& res) {
    res.set_content(R"({"message":"protected data"})", "application/json");
  });

  const auto port = std::stoi(getEnv("PORT", "8443"));
  std::cout << "HTTPS auth server listening on port " << port << '\n';
  server.listen("0.0.0.0", port);
  return 0;
}
