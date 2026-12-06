#include "crypto/Rsa.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>

using namespace ttrace::crypto;

RsaContext::RsaContext() = default;

RsaContext::~RsaContext() {
	if (privateKey_) {
		EVP_PKEY_free(privateKey_);
		privateKey_ = nullptr;
	}
	if (officialPublicKey_) {
		EVP_PKEY_free(officialPublicKey_);
		officialPublicKey_ = nullptr;
	}
}

RsaContext::RsaContext(RsaContext&& other) noexcept
    : privateKey_(other.privateKey_), officialPublicKey_(other.officialPublicKey_), initialized_(other.initialized_) {
	other.privateKey_ = nullptr;
	other.officialPublicKey_ = nullptr;
	other.initialized_ = false;
}

RsaContext& RsaContext::operator=(RsaContext&& other) noexcept {
	if (this != &other) {
		if (privateKey_)
			EVP_PKEY_free(privateKey_);
		if (officialPublicKey_)
			EVP_PKEY_free(officialPublicKey_);

		privateKey_ = other.privateKey_;
		officialPublicKey_ = other.officialPublicKey_;
		initialized_ = other.initialized_;

		other.privateKey_ = nullptr;
		other.officialPublicKey_ = nullptr;
		other.initialized_ = false;
	}
	return *this;
}

bool RsaContext::initialize(const char* pHex, const char* qHex, const char* officialModulusHex,
                            unsigned long publicExponent) {
	// Limpa chaves anteriores se existirem
	if (privateKey_) {
		EVP_PKEY_free(privateKey_);
		privateKey_ = nullptr;
	}
	if (officialPublicKey_) {
		EVP_PKEY_free(officialPublicKey_);
		officialPublicKey_ = nullptr;
	}
	initialized_ = false;

	// === Criar chave privada OpenTibia a partir de p e q ===

	BIGNUM* p = nullptr;
	BIGNUM* q = nullptr;
	if (!BN_dec2bn(&p, pHex) || !BN_dec2bn(&q, qHex)) {
		spdlog::error("Failed to parse RSA primes p and q");
		if (p)
			BN_free(p);
		if (q)
			BN_free(q);
		return false;
	}

	// Calcula n = p * q
	BN_CTX* ctx = BN_CTX_new();
	if (!ctx) {
		spdlog::error("Failed to create BN_CTX");
		BN_free(p);
		BN_free(q);
		return false;
	}

	BIGNUM* n = BN_new();
	if (!n) {
		spdlog::error("Failed to create BIGNUM for n");
		BN_free(p);
		BN_free(q);
		BN_CTX_free(ctx);
		return false;
	}
	if (!BN_mul(n, p, q, ctx)) {
		spdlog::error("Failed to compute n = p * q");
		BN_free(p);
		BN_free(q);
		BN_free(n);
		BN_CTX_free(ctx);
		return false;
	}

	// Calcula φ(n) = (p-1) * (q-1)
	BIGNUM* p_1 = BN_new();
	BIGNUM* q_1 = BN_new();
	BIGNUM* phi = BN_new();
	if (!p_1 || !q_1 || !phi) {
		spdlog::error("Failed to create BIGNUMs for phi calculation");
		BN_free(p);
		BN_free(q);
		BN_free(n);
		if (p_1)
			BN_free(p_1);
		if (q_1)
			BN_free(q_1);
		if (phi)
			BN_free(phi);
		BN_CTX_free(ctx);
		return false;
	}
	if (!BN_sub(p_1, p, BN_value_one()) || !BN_sub(q_1, q, BN_value_one())) {
		spdlog::error("Failed to compute p-1 or q-1");
		BN_free(p);
		BN_free(q);
		BN_free(n);
		BN_free(p_1);
		BN_free(q_1);
		BN_free(phi);
		BN_CTX_free(ctx);
		return false;
	}
	if (!BN_mul(phi, p_1, q_1, ctx)) {
		spdlog::error("Failed to compute phi");
		BN_free(p);
		BN_free(q);
		BN_free(n);
		BN_free(p_1);
		BN_free(q_1);
		BN_free(phi);
		BN_CTX_free(ctx);
		return false;
	}

	// e = 65537 (expoente público padrão)
	BIGNUM* e = BN_new();
	if (!e || !BN_set_word(e, publicExponent)) {
		spdlog::error("Failed to create or set public exponent");
		BN_free(p);
		BN_free(q);
		BN_free(n);
		BN_free(p_1);
		BN_free(q_1);
		BN_free(phi);
		if (e)
			BN_free(e);
		BN_CTX_free(ctx);
		return false;
	}

	// Calcula d = e^-1 mod φ(n) (expoente privado)
	BIGNUM* d = BN_new();
	if (!d) {
		spdlog::error("Failed to create BIGNUM for d");
		BN_free(p);
		BN_free(q);
		BN_free(e);
		BN_free(n);
		BN_free(p_1);
		BN_free(q_1);
		BN_free(phi);
		BN_CTX_free(ctx);
		return false;
	}
	if (!BN_mod_inverse(d, e, phi, ctx)) {
		spdlog::error("Failed to compute private exponent d");
		BN_free(p);
		BN_free(q);
		BN_free(e);
		BN_free(n);
		BN_free(d);
		BN_free(p_1);
		BN_free(q_1);
		BN_free(phi);
		BN_CTX_free(ctx);
		return false;
	}

	spdlog::debug("RSA private key computed from p and q");

	// Cria EVP_PKEY usando a API moderna EVP_PKEY_fromdata (OpenSSL 3.0+)
	OSSL_PARAM_BLD* param_bld = OSSL_PARAM_BLD_new();
	if (!param_bld) {
		spdlog::error("Failed to create OSSL_PARAM_BLD");
		BN_free(p);
		BN_free(q);
		BN_free(e);
		BN_free(n);
		BN_free(d);
		BN_free(p_1);
		BN_free(q_1);
		BN_free(phi);
		BN_CTX_free(ctx);
		return false;
	}

	// Adiciona os parâmetros da chave privada
	if (!OSSL_PARAM_BLD_push_BN(param_bld, OSSL_PKEY_PARAM_RSA_N, n) ||
	    !OSSL_PARAM_BLD_push_BN(param_bld, OSSL_PKEY_PARAM_RSA_E, e) ||
	    !OSSL_PARAM_BLD_push_BN(param_bld, OSSL_PKEY_PARAM_RSA_D, d) ||
	    !OSSL_PARAM_BLD_push_BN(param_bld, OSSL_PKEY_PARAM_RSA_FACTOR1, p) ||
	    !OSSL_PARAM_BLD_push_BN(param_bld, OSSL_PKEY_PARAM_RSA_FACTOR2, q)) {
		spdlog::error("Failed to add RSA key parameters");
		OSSL_PARAM_BLD_free(param_bld);
		BN_free(p);
		BN_free(q);
		BN_free(e);
		BN_free(n);
		BN_free(d);
		BN_free(p_1);
		BN_free(q_1);
		BN_free(phi);
		BN_CTX_free(ctx);
		return false;
	}

	OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(param_bld);
	OSSL_PARAM_BLD_free(param_bld);
	if (!params) {
		spdlog::error("Failed to build OSSL_PARAM");
		BN_free(p);
		BN_free(q);
		BN_free(e);
		BN_free(n);
		BN_free(d);
		BN_free(p_1);
		BN_free(q_1);
		BN_free(phi);
		BN_CTX_free(ctx);
		return false;
	}

	// Cria contexto EVP_PKEY para RSA
	EVP_PKEY_CTX* pkey_ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
	if (!pkey_ctx) {
		spdlog::error("Failed to create EVP_PKEY_CTX for RSA");
		OSSL_PARAM_free(params);
		BN_free(p);
		BN_free(q);
		BN_free(e);
		BN_free(n);
		BN_free(d);
		BN_free(p_1);
		BN_free(q_1);
		BN_free(phi);
		BN_CTX_free(ctx);
		return false;
	}

	// Cria a chave privada a partir dos parâmetros
	if (EVP_PKEY_fromdata_init(pkey_ctx) <= 0 ||
	    EVP_PKEY_fromdata(pkey_ctx, &privateKey_, EVP_PKEY_KEYPAIR, params) <= 0) {
		spdlog::error("Failed to create private key from data");
		EVP_PKEY_CTX_free(pkey_ctx);
		OSSL_PARAM_free(params);
		BN_free(p);
		BN_free(q);
		BN_free(e);
		BN_free(n);
		BN_free(d);
		BN_free(p_1);
		BN_free(q_1);
		BN_free(phi);
		BN_CTX_free(ctx);
		return false;
	}

	EVP_PKEY_CTX_free(pkey_ctx);
	OSSL_PARAM_free(params);

	// Limpa temporários
	BN_free(p);
	BN_free(q);
	BN_free(e);
	BN_free(n);
	BN_free(d);
	BN_free(p_1);
	BN_free(q_1);
	BN_free(phi);
	BN_CTX_free(ctx);

	// === Criar chave pública oficial CipSoft ===

	BIGNUM* nOfficial = nullptr;
	BIGNUM* eOfficial = BN_new();
	if (!eOfficial) {
		spdlog::error("Failed to create exponent BIGNUM");
		EVP_PKEY_free(privateKey_);
		privateKey_ = nullptr;
		return false;
	}

	if (!BN_hex2bn(&nOfficial, officialModulusHex)) {
		spdlog::error("Failed to parse official Tibia RSA modulus");
		EVP_PKEY_free(privateKey_);
		BN_free(eOfficial);
		if (nOfficial)
			BN_free(nOfficial);
		privateKey_ = nullptr;
		return false;
	}

	if (!BN_set_word(eOfficial, publicExponent)) {
		spdlog::error("Failed to set RSA exponent");
		EVP_PKEY_free(privateKey_);
		BN_free(eOfficial);
		BN_free(nOfficial);
		privateKey_ = nullptr;
		return false;
	}

	// Cria EVP_PKEY para chave pública usando EVP_PKEY_fromdata (OpenSSL 3.0+)
	OSSL_PARAM_BLD* pub_param_bld = OSSL_PARAM_BLD_new();
	if (!pub_param_bld) {
		spdlog::error("Failed to create OSSL_PARAM_BLD for public key");
		EVP_PKEY_free(privateKey_);
		BN_free(eOfficial);
		BN_free(nOfficial);
		privateKey_ = nullptr;
		return false;
	}

	// Adiciona os parâmetros da chave pública (apenas n e e)
	if (!OSSL_PARAM_BLD_push_BN(pub_param_bld, OSSL_PKEY_PARAM_RSA_N, nOfficial) ||
	    !OSSL_PARAM_BLD_push_BN(pub_param_bld, OSSL_PKEY_PARAM_RSA_E, eOfficial)) {
		spdlog::error("Failed to add RSA public key parameters");
		OSSL_PARAM_BLD_free(pub_param_bld);
		EVP_PKEY_free(privateKey_);
		BN_free(eOfficial);
		BN_free(nOfficial);
		privateKey_ = nullptr;
		return false;
	}

	OSSL_PARAM* pub_params = OSSL_PARAM_BLD_to_param(pub_param_bld);
	OSSL_PARAM_BLD_free(pub_param_bld);
	if (!pub_params) {
		spdlog::error("Failed to build OSSL_PARAM for public key");
		EVP_PKEY_free(privateKey_);
		BN_free(eOfficial);
		BN_free(nOfficial);
		privateKey_ = nullptr;
		return false;
	}

	// Cria contexto EVP_PKEY para RSA
	EVP_PKEY_CTX* pub_pkey_ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
	if (!pub_pkey_ctx) {
		spdlog::error("Failed to create EVP_PKEY_CTX for public RSA key");
		OSSL_PARAM_free(pub_params);
		EVP_PKEY_free(privateKey_);
		BN_free(eOfficial);
		BN_free(nOfficial);
		privateKey_ = nullptr;
		return false;
	}

	// Cria a chave pública a partir dos parâmetros
	if (EVP_PKEY_fromdata_init(pub_pkey_ctx) <= 0 ||
	    EVP_PKEY_fromdata(pub_pkey_ctx, &officialPublicKey_, EVP_PKEY_PUBLIC_KEY, pub_params) <= 0) {
		spdlog::error("Failed to create public key from data");
		EVP_PKEY_CTX_free(pub_pkey_ctx);
		OSSL_PARAM_free(pub_params);
		EVP_PKEY_free(privateKey_);
		BN_free(eOfficial);
		BN_free(nOfficial);
		privateKey_ = nullptr;
		return false;
	}

	EVP_PKEY_CTX_free(pub_pkey_ctx);
	OSSL_PARAM_free(pub_params);
	BN_free(eOfficial);
	BN_free(nOfficial);

	spdlog::debug("Official CipSoft RSA public key loaded");

	initialized_ = true;
	return true;
}

namespace {

// Chave publica RSA (n, e) a partir do modulo em hex. nullptr em erro.
EVP_PKEY* buildRsaPublicKey(const char* modulusHex, unsigned long publicExponent) {
	BIGNUM* n = nullptr;
	BIGNUM* e = BN_new();
	OSSL_PARAM_BLD* bld = nullptr;
	OSSL_PARAM* params = nullptr;
	EVP_PKEY_CTX* ctx = nullptr;
	EVP_PKEY* key = nullptr;

	if (e && BN_hex2bn(&n, modulusHex) && BN_set_word(e, publicExponent) && (bld = OSSL_PARAM_BLD_new()) &&
	    OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n) && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e) &&
	    (params = OSSL_PARAM_BLD_to_param(bld)) && (ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr)) &&
	    EVP_PKEY_fromdata_init(ctx) > 0) {
		if (EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
			key = nullptr;
		}
	}

	EVP_PKEY_CTX_free(ctx);
	OSSL_PARAM_free(params);
	OSSL_PARAM_BLD_free(bld);
	BN_free(e);
	BN_free(n);
	return key;
}

}  // namespace

bool RsaContext::initializeFromPrivateKeyPem(const std::string& pem, const char* serverModulusHex,
                                             unsigned long publicExponent) {
	if (privateKey_) {
		EVP_PKEY_free(privateKey_);
		privateKey_ = nullptr;
	}
	if (officialPublicKey_) {
		EVP_PKEY_free(officialPublicKey_);
		officialPublicKey_ = nullptr;
	}
	initialized_ = false;

	BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
	if (!bio) {
		spdlog::error("Failed to create BIO for the RSA private key");
		return false;
	}
	privateKey_ = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
	BIO_free(bio);
	// O conteudo da chave nunca vai para o log, so o motivo da falha.
	if (!privateKey_) {
		spdlog::error("RSA private key: PEM invalido ou protegido por senha");
		return false;
	}
	if (EVP_PKEY_get_base_id(privateKey_) != EVP_PKEY_RSA || EVP_PKEY_get_bits(privateKey_) != 1024) {
		spdlog::error("RSA private key: esperado RSA de 1024 bits, veio {} bits", EVP_PKEY_get_bits(privateKey_));
		EVP_PKEY_free(privateKey_);
		privateKey_ = nullptr;
		return false;
	}

	if (serverModulusHex && *serverModulusHex) {
		officialPublicKey_ = buildRsaPublicKey(serverModulusHex, publicExponent);
	} else {
		officialPublicKey_ = EVP_PKEY_dup(privateKey_);
	}
	if (!officialPublicKey_) {
		spdlog::error("Failed to build the server RSA public key");
		EVP_PKEY_free(privateKey_);
		privateKey_ = nullptr;
		return false;
	}

	initialized_ = true;
	return true;
}

int RsaContext::decryptClientBlock(const uint8_t* encrypted, uint8_t* decrypted) {
	if (!initialized_ || !privateKey_) {
		spdlog::error("RSA context not initialized");
		return -1;
	}

	if (!encrypted || !decrypted) {
		spdlog::error("Invalid null pointer passed to decryptClientBlock");
		return -1;
	}

	// Cria contexto EVP para decriptação
	EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(privateKey_, nullptr);
	if (!ctx) {
		spdlog::error("Failed to create EVP_PKEY_CTX for decryption");
		return -1;
	}

	if (EVP_PKEY_decrypt_init(ctx) <= 0) {
		spdlog::error("Failed to initialize EVP_PKEY decryption");
		EVP_PKEY_CTX_free(ctx);
		return -1;
	}

	// Configurar para RSA_NO_PADDING
	if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_NO_PADDING) <= 0) {
		spdlog::error("Failed to set RSA padding mode");
		EVP_PKEY_CTX_free(ctx);
		return -1;
	}

	// Decripta
	size_t outlen = 128;
	if (EVP_PKEY_decrypt(ctx, decrypted, &outlen, encrypted, 128) <= 0) {
		spdlog::warn("RSA decryption failed");
		EVP_PKEY_CTX_free(ctx);
		return -1;
	}

	EVP_PKEY_CTX_free(ctx);
	return static_cast<int>(outlen);
}

int RsaContext::encryptForOfficialServer(const uint8_t* decrypted, uint8_t* encrypted) {
	if (!initialized_ || !officialPublicKey_) {
		spdlog::error("RSA context not initialized");
		return -1;
	}

	if (!decrypted || !encrypted) {
		spdlog::error("Invalid null pointer passed to encryptForOfficialServer");
		return -1;
	}

	// Cria contexto EVP para encriptação
	EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(officialPublicKey_, nullptr);
	if (!ctx) {
		spdlog::error("Failed to create EVP_PKEY_CTX for encryption");
		return -1;
	}

	if (EVP_PKEY_encrypt_init(ctx) <= 0) {
		spdlog::error("Failed to initialize EVP_PKEY encryption");
		EVP_PKEY_CTX_free(ctx);
		return -1;
	}

	// Configurar para RSA_NO_PADDING
	if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_NO_PADDING) <= 0) {
		spdlog::error("Failed to set RSA padding mode");
		EVP_PKEY_CTX_free(ctx);
		return -1;
	}

	// Encripta
	size_t outlen = 128;
	if (EVP_PKEY_encrypt(ctx, encrypted, &outlen, decrypted, 128) <= 0) {
		spdlog::warn("RSA encryption failed");
		EVP_PKEY_CTX_free(ctx);
		return -1;
	}

	EVP_PKEY_CTX_free(ctx);
	return static_cast<int>(outlen);
}
