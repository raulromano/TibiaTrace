#include <array>
#include <catch2/catch_test_macros.hpp>
#include <cstdint>
#include <stdexcept>
#include <vector>

#include "crypto/Xtea.hpp"

using ttrace::crypto::xteaDecrypt;
using ttrace::crypto::xteaEncrypt;
using ttrace::crypto::XteaKey;

namespace {

// Chave 00 01 02 ... 0F, como chega no pacote de login (16 bytes)
constexpr std::array<uint8_t, 16> KEY_BYTES = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
};

XteaKey makeKey() {
	XteaKey key;
	key.setXteaKeys(KEY_BYTES.data());
	return key;
}

}  // namespace

TEST_CASE("XteaKey le quatro palavras de 32 bits em little-endian", "[xtea]") {
	const XteaKey key = makeKey();

	CHECK(key.key[0] == 0x03020100u);
	CHECK(key.key[1] == 0x07060504u);
	CHECK(key.key[2] == 0x0B0A0908u);
	CHECK(key.key[3] == 0x0F0E0D0Cu);
}

TEST_CASE("XTEA criptografa conforme vetor conhecido", "[xtea]") {
	// Vetor calculado com uma implementacao independente do XTEA
	// (32 rounds, palavras little-endian, como no protocolo do Tibia).
	std::vector<uint8_t> data = {
	    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	};
	const std::vector<uint8_t> expected = {
	    0xCA, 0xE7, 0x69, 0x7E, 0x00, 0x6E, 0xE9, 0x21, 0xFA, 0xF7, 0x40, 0xA9, 0x4F, 0xC9, 0x9E, 0x85,
	};

	xteaEncrypt(data.data(), data.size(), makeKey());

	CHECK(data == expected);
}

TEST_CASE("XTEA descriptografa o que criptografou", "[xtea]") {
	std::vector<uint8_t> original(64);
	for (size_t i = 0; i < original.size(); ++i) {
		original[i] = static_cast<uint8_t>((i * 37 + 11) & 0xFF);
	}
	std::vector<uint8_t> data = original;
	const XteaKey key = makeKey();

	xteaEncrypt(data.data(), data.size(), key);
	CHECK(data != original);

	xteaDecrypt(data.data(), data.size(), key);
	CHECK(data == original);
}

TEST_CASE("XTEA com chave diferente nao recupera os dados", "[xtea]") {
	const std::vector<uint8_t> original = {1, 2, 3, 4, 5, 6, 7, 8};
	std::vector<uint8_t> data = original;

	xteaEncrypt(data.data(), data.size(), makeKey());

	XteaKey otherKey = makeKey();
	otherKey.key[0] ^= 1u;
	xteaDecrypt(data.data(), data.size(), otherKey);

	CHECK(data != original);
}

TEST_CASE("XTEA rejeita tamanho que nao e multiplo de 8", "[xtea]") {
	std::vector<uint8_t> data(12, 0xAB);
	const XteaKey key = makeKey();

	CHECK_THROWS_AS(xteaEncrypt(data.data(), data.size(), key), std::runtime_error);
	CHECK_THROWS_AS(xteaDecrypt(data.data(), data.size(), key), std::runtime_error);
}

TEST_CASE("XTEA aceita buffer vazio", "[xtea]") {
	std::vector<uint8_t> data;
	const XteaKey key = makeKey();

	CHECK_NOTHROW(xteaEncrypt(data.data(), data.size(), key));
	CHECK_NOTHROW(xteaDecrypt(data.data(), data.size(), key));
}

TEST_CASE("XTEA com delta customizado (servidor com XTEA proprio)", "[xtea]") {
	struct ResetDelta {
		~ResetDelta() { ttrace::crypto::setXteaDelta(ttrace::crypto::XTEA_DEFAULT_DELTA); }
	} reset;

	const XteaKey key = makeKey();
	std::vector<uint8_t> plain(16);
	for (size_t i = 0; i < plain.size(); ++i) {
		plain[i] = static_cast<uint8_t>(i);
	}

	// Vetores calculados com uma implementacao independente (Python), mesma estrutura de 32 rounds
	const std::vector<uint8_t> expectedDefault = {0x25, 0x60, 0x04, 0xE1, 0xF5, 0x5B, 0xC0, 0xC7,
	                                              0xFF, 0x8E, 0x2B, 0x33, 0x26, 0x3A, 0x17, 0xF6};
	const std::vector<uint8_t> expectedCustom = {0x4B, 0x37, 0x5F, 0xC5, 0x2E, 0x69, 0x05, 0x05,
	                                             0xA3, 0xC6, 0xCE, 0x8C, 0x3E, 0x73, 0x2F, 0x1F};

	CHECK(ttrace::crypto::xteaDelta() == ttrace::crypto::XTEA_DEFAULT_DELTA);
	std::vector<uint8_t> data = plain;
	xteaEncrypt(data.data(), data.size(), key);
	CHECK(data == expectedDefault);

	ttrace::crypto::setXteaDelta(0x12345679u);
	data = plain;
	xteaEncrypt(data.data(), data.size(), key);
	CHECK(data == expectedCustom);
	xteaDecrypt(data.data(), data.size(), key);
	CHECK(data == plain);
}
