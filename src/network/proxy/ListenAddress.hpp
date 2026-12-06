#pragma once

#include <asio/ip/address.hpp>
#include <asio/ip/address_v4.hpp>
#include <cctype>
#include <string>
#include <string_view>

// Endereco de escuta do proxy HTTP de login.
//
// Padrao: 127.0.0.1, so a propria maquina alcanca o proxy. O proxy repassa
// e-mail e senha da conta para o servidor de login, entao abrir em todas as
// interfaces (0.0.0.0) e opt-in, para quem roda o cliente em outra maquina
// da rede:
//   - opcao "loginListenAll" do POST /api/start (caixa no painel), ou
//   - variavel de ambiente TIBIATRACE_LOGIN_LISTEN_ALL=1 (true, yes e on tambem valem).
namespace ttrace::network {

inline constexpr const char* LOGIN_LISTEN_ALL_ENV = "TIBIATRACE_LOGIN_LISTEN_ALL";

/// "1", "true", "yes" ou "on", sem diferenciar maiusculas e ignorando espacos nas pontas.
inline bool isEnabledFlag(std::string_view value) {
	while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front()))) {
		value.remove_prefix(1);
	}
	while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back()))) {
		value.remove_suffix(1);
	}
	std::string lower;
	lower.reserve(value.size());
	for (char c : value) {
		lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
	}
	return lower == "1" || lower == "true" || lower == "yes" || lower == "on";
}

/// @param listenAllRequested opcao vinda do painel/API
/// @param envValue valor de TIBIATRACE_LOGIN_LISTEN_ALL (nullptr quando ausente)
inline asio::ip::address loginProxyListenAddress(bool listenAllRequested, const char* envValue) {
	if (listenAllRequested || (envValue != nullptr && isEnabledFlag(envValue))) {
		return asio::ip::address_v4::any();
	}
	return asio::ip::address_v4::loopback();
}

}  // namespace ttrace::network
