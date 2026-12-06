#include <array>
#include <catch2/catch_test_macros.hpp>
#include <cstdint>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <string>

#include "crypto/Rsa.hpp"
#include "utils/Constants.hpp"

using ttrace::crypto::RsaContext;
using namespace ttrace::utils::constants;

namespace {

using Block = std::array<uint8_t, RSA_BLOCK_SIZE>;

Block makeBlock() {
	Block block{};
	for (size_t i = 1; i < block.size(); ++i) {
		block[i] = static_cast<uint8_t>((i * 13 + 5) & 0xFF);
	}
	return block;
}

// Gera uma chave RSA nova e devolve o PEM (PKCS#8, como o key.pem do Canary). Nada fica em disco.
std::string generatePem(int bits) {
	EVP_PKEY* key = EVP_RSA_gen(static_cast<unsigned int>(bits));
	REQUIRE(key != nullptr);
	BIO* bio = BIO_new(BIO_s_mem());
	REQUIRE(PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr) == 1);
	char* data = nullptr;
	const long size = BIO_get_mem_data(bio, &data);
	std::string pem(data, static_cast<size_t>(size));
	BIO_free(bio);
	EVP_PKEY_free(key);
	return pem;
}

}  // namespace

TEST_CASE("Chave privada PEM de servidor com chave propria", "[rsa][pem]") {
	const std::string pem = generatePem(1024);

	SECTION("descriptografa o que a parte publica da mesma chave criptografou") {
		RsaContext rsa;
		REQUIRE(rsa.initializeFromPrivateKeyPem(pem));
		REQUIRE(rsa.isInitialized());

		const Block original = makeBlock();
		Block encrypted{};
		Block decrypted{};
		REQUIRE(rsa.encryptForOfficialServer(original.data(), encrypted.data()) == static_cast<int>(RSA_BLOCK_SIZE));
		CHECK(encrypted != original);
		REQUIRE(rsa.decryptClientBlock(encrypted.data(), decrypted.data()) == static_cast<int>(RSA_BLOCK_SIZE));
		CHECK(decrypted == original);
	}

	SECTION("re-encripta para outro modulo quando informado") {
		RsaContext rsa;
		REQUIRE(rsa.initializeFromPrivateKeyPem(pem, OPENTIBIA_RSA_PUBLIC_KEY_MODULUS_HEX));

		RsaContext openTibia;
		REQUIRE(openTibia.initialize(CANARY_RSA_P, CANARY_RSA_Q, OPENTIBIA_RSA_PUBLIC_KEY_MODULUS_HEX,
		                             TIBIA_RSA_PUBLIC_KEY_EXPONENT));

		const Block original = makeBlock();
		Block encrypted{};
		Block decrypted{};
		REQUIRE(rsa.encryptForOfficialServer(original.data(), encrypted.data()) == static_cast<int>(RSA_BLOCK_SIZE));
		REQUIRE(openTibia.decryptClientBlock(encrypted.data(), decrypted.data()) == static_cast<int>(RSA_BLOCK_SIZE));
		CHECK(decrypted == original);
	}
}

TEST_CASE("Chave privada PEM invalida e recusada", "[rsa][pem]") {
	RsaContext rsa;
	CHECK_FALSE(rsa.initializeFromPrivateKeyPem(""));
	CHECK_FALSE(rsa.initializeFromPrivateKeyPem("-----BEGIN PRIVATE KEY-----\nlixo\n-----END PRIVATE KEY-----\n"));
	CHECK_FALSE(rsa.isInitialized());

	// O protocolo usa blocos de 128 bytes: chave de 2048 bits nao serve
	CHECK_FALSE(rsa.initializeFromPrivateKeyPem(generatePem(2048)));
	CHECK_FALSE(rsa.isInitialized());
}
