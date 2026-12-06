#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>
#include <string>

#include "utils/Redact.hpp"

using namespace ttrace::utils::redact;

TEST_CASE("isSensitiveKey reconhece chaves de credencial sem diferenciar maiusculas", "[redact]") {
	CHECK(isSensitiveKey("sessionkey"));
	CHECK(isSensitiveKey("sessionKey"));
	CHECK(isSensitiveKey("password"));
	CHECK(isSensitiveKey("accountPassword"));
	CHECK(isSensitiveKey("accessToken"));
	CHECK(isSensitiveKey("Cookie"));
	CHECK(isSensitiveKey("Authorization"));
	CHECK_FALSE(isSensitiveKey("worlds"));
	CHECK_FALSE(isSensitiveKey("externaladdress"));
	CHECK_FALSE(isSensitiveKey("name"));
}

TEST_CASE("redactJson troca os valores sensiveis em qualquer nivel", "[redact]") {
	const auto input = nlohmann::json::parse(R"({
		"session": {"sessionkey": "abc123", "lastlogintime": 0, "ispremium": true},
		"playdata": {"worlds": [{"name": "ReL", "externaladdress": "1.2.3.4", "token": "t0k"}]},
		"password": "segredo"
	})");

	const auto out = redactJson(input);

	CHECK(out["session"]["sessionkey"] == "***");
	CHECK(out["session"]["ispremium"] == true);
	CHECK(out["playdata"]["worlds"][0]["name"] == "ReL");
	CHECK(out["playdata"]["worlds"][0]["externaladdress"] == "1.2.3.4");
	CHECK(out["playdata"]["worlds"][0]["token"] == "***");
	CHECK(out["password"] == "***");

	const std::string dumped = out.dump();
	CHECK(dumped.find("abc123") == std::string::npos);
	CHECK(dumped.find("segredo") == std::string::npos);
	CHECK(dumped.find("t0k") == std::string::npos);

	// A entrada original nao e alterada
	CHECK(input["session"]["sessionkey"] == "abc123");
}

TEST_CASE("redactJsonText nao vaza texto que nao e JSON", "[redact]") {
	CHECK(redactJsonText(R"({"sessionkey":"xyz"})") == R"({"sessionkey":"***"})");

	const std::string garbage = "sessionkey=xyz&password=123";
	const std::string out = redactJsonText(garbage);
	CHECK(out.find("xyz") == std::string::npos);
	CHECK(out.find("123") == std::string::npos);
	CHECK(out.find(std::to_string(garbage.size())) != std::string::npos);
}

TEST_CASE("redactHeaderValue e redactSecret mostram so o necessario", "[redact]") {
	CHECK(redactHeaderValue("Cookie", "sid=1") == "***");
	CHECK(redactHeaderValue("Content-Type", "application/json") == "application/json");
	CHECK(redactSecret("abcdef") == "*** (6 bytes)");
}
