#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

// Forward declarations para evitar incluir openssl no header
struct evp_pkey_st;
typedef struct evp_pkey_st EVP_PKEY;

namespace ttrace::crypto {

/**
 * Encapsula operações RSA para o protocolo Tibia
 */
class RsaContext {
public:
	RsaContext();
	~RsaContext();

	// Não permitir cópia (RSA* não deve ser copiado)
	RsaContext(const RsaContext&) = delete;
	RsaContext& operator=(const RsaContext&) = delete;

	// Permitir movimentação
	RsaContext(RsaContext&&) noexcept;
	RsaContext& operator=(RsaContext&&) noexcept;

	/**
	 * Inicializa chaves RSA para OpenTibia e servidor oficial
	 * @param pHex String hexadecimal do primo p
	 * @param qHex String hexadecimal do primo q
	 * @param officialModulusHex Módulo da chave pública oficial do Tibia
	 * @param publicExponent Expoente público (padrão 65537)
	 * @return true se sucesso
	 */
	bool initialize(const char* pHex, const char* qHex, const char* officialModulusHex,
	                unsigned long publicExponent = 65537);

	/**
	 * Inicializa a partir de uma chave privada RSA em PEM (servidor com chave propria, como o key.pem do Canary).
	 * A chave privada descriptografa o bloco do cliente. A re-encriptacao usa serverModulusHex quando informado,
	 * senao a parte publica da propria chave (cliente e servidor com o mesmo par, o caso de um OT com chave propria).
	 * @param pem Conteudo do arquivo PEM (nunca o caminho)
	 * @param serverModulusHex Modulo publico do servidor destino em hex, ou nullptr/vazio para usar o da propria chave
	 * @return true se sucesso (chave RSA de 1024 bits)
	 */
	bool initializeFromPrivateKeyPem(const std::string& pem, const char* serverModulusHex = nullptr,
	                                 unsigned long publicExponent = 65537);

	/**
	 * Descriptografa bloco RSA do cliente
	 * @param encrypted Dados criptografados (128 bytes)
	 * @param decrypted Buffer para dados descriptografados (128 bytes)
	 * @return Tamanho dos dados descriptografados, ou -1 em erro
	 */
	int decryptClientBlock(const uint8_t* encrypted, uint8_t* decrypted);

	/**
	 * Re-encripta bloco RSA para servidor oficial
	 * @param decrypted Dados descriptografados
	 * @param encrypted Buffer para dados criptografados (128 bytes)
	 * @return Tamanho dos dados criptografados, ou -1 em erro
	 */
	int encryptForOfficialServer(const uint8_t* decrypted, uint8_t* encrypted);

	bool isInitialized() const { return initialized_; }

private:
	EVP_PKEY* privateKey_ = nullptr;         // Chave privada OpenTibia (EVP API)
	EVP_PKEY* officialPublicKey_ = nullptr;  // Chave pública oficial CipSoft (EVP API)
	bool initialized_ = false;
};

}  // namespace ttrace::crypto
