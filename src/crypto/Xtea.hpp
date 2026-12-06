#pragma once
#include <cstddef>
#include <cstdint>

namespace ttrace::crypto {

struct XteaKey {
	uint32_t key[4]{};
	void setXteaKeys(const uint8_t* data);
};

/// Delta padrao do XTEA (o que todo cliente Tibia/OTClient usa).
inline constexpr uint32_t XTEA_DEFAULT_DELTA = 0x9E3779B9u;

/// Servidores com XTEA customizado trocam essa constante. Vale para todas as sessoes do sniffer; o valor padrao e
/// XTEA_DEFAULT_DELTA. A soma inicial da decifragem e derivada (delta * 32), entao basta o delta.
void setXteaDelta(uint32_t delta);
uint32_t xteaDelta();

void xteaEncrypt(uint8_t* data, size_t len, const XteaKey& keyMaterial);
void xteaDecrypt(uint8_t* data, size_t len, const XteaKey& keyMaterial);

}  // namespace ttrace::crypto
