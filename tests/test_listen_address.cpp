#include <catch2/catch_test_macros.hpp>

#include "network/proxy/ListenAddress.hpp"

using ttrace::network::isEnabledFlag;
using ttrace::network::loginProxyListenAddress;

TEST_CASE("Proxy de login escuta so em 127.0.0.1 por padrao", "[proxy][listen]") {
	const auto address = loginProxyListenAddress(false, nullptr);
	CHECK(address.is_loopback());
	CHECK(address.to_string() == "127.0.0.1");
}

TEST_CASE("Todas as interfaces so com opt-in do painel ou da variavel de ambiente", "[proxy][listen]") {
	CHECK(loginProxyListenAddress(true, nullptr).to_string() == "0.0.0.0");
	CHECK(loginProxyListenAddress(false, "1").to_string() == "0.0.0.0");
	CHECK(loginProxyListenAddress(false, " TRUE ").to_string() == "0.0.0.0");
	CHECK(loginProxyListenAddress(false, "yes").is_unspecified());

	// Valores desligados ou estranhos continuam no loopback
	CHECK(loginProxyListenAddress(false, "0").is_loopback());
	CHECK(loginProxyListenAddress(false, "").is_loopback());
	CHECK(loginProxyListenAddress(false, "false").is_loopback());
	CHECK(loginProxyListenAddress(false, "0.0.0.0").is_loopback());
}

TEST_CASE("isEnabledFlag aceita 1, true, yes e on", "[proxy][listen]") {
	CHECK(isEnabledFlag("1"));
	CHECK(isEnabledFlag("On"));
	CHECK(isEnabledFlag("\tyes\n"));
	CHECK_FALSE(isEnabledFlag("2"));
	CHECK_FALSE(isEnabledFlag("off"));
	CHECK_FALSE(isEnabledFlag("enabled"));
}
