#include <catch2/catch_test_macros.hpp>
#include <cstdint>
#include <vector>

#include "utils/Constants.hpp"
#include "utils/PacketFraming.hpp"

using ttrace::utils::framing::FrameStatus;
using ttrace::utils::framing::inspectFrame;

namespace {

std::vector<uint8_t> makeFrame(uint16_t blocks, size_t bodyBytesPresent) {
	std::vector<uint8_t> frame = {static_cast<uint8_t>(blocks & 0xFF), static_cast<uint8_t>(blocks >> 8), 0, 0, 0, 0};
	frame.resize(frame.size() + bodyBytesPresent, 0xAA);
	return frame;
}

}  // namespace

TEST_CASE("inspectFrame pede mais dados enquanto o header nao chegou", "[framing]") {
	CHECK(inspectFrame({}).status == FrameStatus::NeedMoreData);
	const std::vector<uint8_t> oneByte = {0x01};
	CHECK(inspectFrame(oneByte).status == FrameStatus::NeedMoreData);
}

TEST_CASE("inspectFrame calcula o tamanho total e reconhece pacote completo", "[framing]") {
	const auto partial = makeFrame(2, 10);
	const auto info = inspectFrame(partial);
	CHECK(info.status == FrameStatus::NeedMoreData);
	CHECK(info.totalSize == 6 + 16);

	const auto full = makeFrame(2, 16);
	CHECK(inspectFrame(full).status == FrameStatus::Complete);

	// Bytes a mais (proximo pacote) nao atrapalham
	const auto withNext = makeFrame(2, 20);
	CHECK(inspectFrame(withNext).status == FrameStatus::Complete);
	CHECK(inspectFrame(withNext).totalSize == 22);
}

TEST_CASE("inspectFrame rejeita tamanhos absurdos antes de esperar bytes", "[framing]") {
	CHECK(inspectFrame(makeFrame(0, 8)).status == FrameStatus::Invalid);

	// 0xFFFF blocos = ~512 KiB declarados, acima do limite padrao
	const auto huge = makeFrame(0xFFFF, 0);
	CHECK(inspectFrame(huge).status == FrameStatus::Invalid);

	// Exatamente no limite ainda e aceito
	const auto maxBlocks = static_cast<uint16_t>(ttrace::utils::constants::MAX_DECLARED_PACKET_SIZE / 8);
	CHECK(inspectFrame(makeFrame(maxBlocks, 0)).status == FrameStatus::NeedMoreData);
	CHECK(inspectFrame(makeFrame(static_cast<uint16_t>(maxBlocks + 1), 0)).status == FrameStatus::Invalid);
}

TEST_CASE("Limites do proxy sao coerentes", "[framing]") {
	STATIC_REQUIRE(ttrace::utils::constants::MAX_DECLARED_PACKET_SIZE + 6 <
	               ttrace::utils::constants::MAX_ACCUMULATION_BUFFER_SIZE);
}
