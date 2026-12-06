#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "utils/Constants.hpp"

// Leitura do envelope de transporte dos pacotes 14.05+:
// [u16 quantidade de blocos de 8 bytes][u32 sequence/flags][blocos * 8 bytes]
namespace ttrace::utils::framing {

constexpr size_t FRAME_HEADER_SIZE = 2 + 4;

enum class FrameStatus : uint8_t {
	NeedMoreData,  // Header ou corpo ainda incompletos
	Complete,      // Ha um pacote inteiro no inicio do buffer
	Invalid,       // Tamanho declarado impossivel (zero ou acima do limite)
};

struct FrameInfo {
	FrameStatus status = FrameStatus::NeedMoreData;
	size_t totalSize = 0;  // Header + dados, quando o header ja foi lido
};

/// Inspeciona o inicio do buffer e diz se ha um pacote completo, sem consumir nada.
/// Valida o tamanho declarado ANTES de esperar mais bytes, para nao acumular lixo.
inline FrameInfo inspectFrame(std::span<const uint8_t> buffer,
                              size_t maxDeclaredSize = ttrace::utils::constants::MAX_DECLARED_PACKET_SIZE) {
	if (buffer.size() < 2) {
		return {FrameStatus::NeedMoreData, 0};
	}

	const size_t blockCount = static_cast<size_t>(buffer[0]) | (static_cast<size_t>(buffer[1]) << 8);
	const size_t dataSize = blockCount * 8;
	const size_t totalSize = FRAME_HEADER_SIZE + dataSize;

	if (blockCount == 0 || dataSize > maxDeclaredSize) {
		return {FrameStatus::Invalid, totalSize};
	}
	if (buffer.size() < totalSize) {
		return {FrameStatus::NeedMoreData, totalSize};
	}
	return {FrameStatus::Complete, totalSize};
}

}  // namespace ttrace::utils::framing
