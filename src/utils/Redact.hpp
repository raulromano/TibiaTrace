#pragma once

#include <array>
#include <cctype>
#include <format>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>

// Utilitarios para nunca gravar segredos (sessionkey, senha, tokens, cookies) em log.
// Tudo o que vem do login HTTP ou do pacote de login do jogo deve passar por aqui
// antes de chegar no spdlog ou no dashboard.
namespace ttrace::utils::redact {

inline constexpr std::string_view MASK = "***";

namespace detail {

inline std::string lower(std::string_view value) {
	std::string out(value);
	for (char& ch : out) {
		ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
	}
	return out;
}

}  // namespace detail

/// Diz se uma chave JSON (ou nome de header HTTP) carrega um valor sensivel.
/// A comparacao ignora maiusculas e procura por trechos ("sessionKey", "accessToken", "X-Auth-Token" etc.).
inline bool isSensitiveKey(std::string_view key) {
	static constexpr std::array<std::string_view, 10> FRAGMENTS = {
	    "password", "passwd",        "sessionkey",    "session_key", "token",
	    "secret",   "authenticator", "authorization", "cookie",      "xtea",
	};
	const std::string lowered = detail::lower(key);
	for (const auto fragment : FRAGMENTS) {
		if (lowered.find(fragment) != std::string::npos) {
			return true;
		}
	}
	return false;
}

/// Copia do JSON com todos os valores de chaves sensiveis trocados por "***" (recursivo).
inline nlohmann::json redactJson(const nlohmann::json& value) {
	if (value.is_object()) {
		nlohmann::json out = nlohmann::json::object();
		for (auto it = value.begin(); it != value.end(); ++it) {
			if (isSensitiveKey(it.key())) {
				out[it.key()] = MASK;
			} else {
				out[it.key()] = redactJson(it.value());
			}
		}
		return out;
	}
	if (value.is_array()) {
		nlohmann::json out = nlohmann::json::array();
		for (const auto& item : value) {
			out.push_back(redactJson(item));
		}
		return out;
	}
	return value;
}

/// Versao para texto: se for JSON valido devolve o dump redigido; caso contrario devolve
/// so o tamanho, porque nao da para saber onde esta o segredo.
inline std::string redactJsonText(std::string_view text) {
	const auto parsed = nlohmann::json::parse(text, nullptr, false);
	if (parsed.is_discarded()) {
		return std::format("<{} bytes, nao-JSON omitido>", text.size());
	}
	return redactJson(parsed).dump();
}

/// Valor de header HTTP pronto para log ("***" quando o header e sensivel).
inline std::string redactHeaderValue(std::string_view name, std::string_view value) {
	if (isSensitiveKey(name)) {
		return std::string(MASK);
	}
	return std::string(value);
}

/// Segredo avulso (sessionKey do pacote de login, por exemplo): mostra so o tamanho.
inline std::string redactSecret(std::string_view secret) {
	return std::format("{} ({} bytes)", MASK, secret.size());
}

}  // namespace ttrace::utils::redact
