#include <catch2/catch_test_macros.hpp>
#include <cstdint>
#include <vector>

#include "crypto/Xtea.hpp"
#include "protocol/TrafficStats.hpp"
#include "protocol/codec/SessionState.hpp"
#include "protocol/parsers/ClientPacketParser.hpp"
#include "protocol/parsers/ServerPacketParser.hpp"

using ttrace::protocol::PacketDirection;
using ttrace::protocol::TrafficStats;
using ttrace::protocol::codec::SessionState;

namespace {

ttrace::crypto::XteaKey trafficKey() {
	const uint8_t bytes[16] = {3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3};
	ttrace::crypto::XteaKey key;
	key.setXteaKeys(bytes);
	return key;
}

std::vector<uint8_t> envelope(const std::vector<uint8_t>& payload, const ttrace::crypto::XteaKey& key, uint32_t seq) {
	const size_t inner = 1 + payload.size();
	const size_t padding = (8 - (inner % 8)) % 8;
	std::vector<uint8_t> data(inner + padding, 0);
	data[0] = static_cast<uint8_t>(padding);
	std::copy(payload.begin(), payload.end(), data.begin() + 1);
	ttrace::crypto::xteaEncrypt(data.data(), data.size(), key);
	const auto blocks = static_cast<uint16_t>(data.size() / 8);
	std::vector<uint8_t> out = {static_cast<uint8_t>(blocks & 0xFF),      static_cast<uint8_t>(blocks >> 8),
	                            static_cast<uint8_t>(seq & 0xFF),         static_cast<uint8_t>((seq >> 8) & 0xFF),
	                            static_cast<uint8_t>((seq >> 16) & 0xFF), static_cast<uint8_t>((seq >> 24) & 0x7F)};
	out.insert(out.end(), data.begin(), data.end());
	return out;
}

SessionState trafficSession() {
	SessionState session;
	session.firstMessageServerToClient = false;
	session.firstMessageClientToServer = false;
	session.encryptionXteaEnabled = true;
	session.xtea = trafficKey();
	return session;
}

}  // namespace

TEST_CASE("TrafficStats soma pacotes e bytes por direcao e zera no reset", "[traffic]") {
	auto& stats = TrafficStats::instance();
	stats.reset();

	stats.recordPacket(PacketDirection::Client);
	stats.recordPacket(PacketDirection::Server);
	stats.recordPacket(PacketDirection::Server);
	stats.recordBytes(PacketDirection::Client, 40);
	stats.recordBytes(PacketDirection::Server, 1000);
	stats.recordBytes(PacketDirection::Server, 24);

	auto s = stats.snapshot();
	CHECK(s.clientPackets == 1);
	CHECK(s.serverPackets == 2);
	CHECK(s.totalPackets() == 3);
	CHECK(s.clientBytes == 40);
	CHECK(s.serverBytes == 1024);
	CHECK(s.totalBytes() == 1064);

	stats.reset();
	s = stats.snapshot();
	CHECK(s.totalPackets() == 0);
	CHECK(s.totalBytes() == 0);
}

TEST_CASE("Cada pacote despachado pelos parsers conta na sua direcao", "[traffic]") {
	auto& stats = TrafficStats::instance();
	stats.reset();
	SessionState session = trafficSession();

	// Servidor: uma mensagem com 3 pacotes (ENTER_GAME, ENTER_GAME e um opcode desconhecido)
	const auto server = envelope({0x0F, 0x0F, 0x01, 0xAA}, session.xtea, 1);
	ttrace::protocol::parsers::ServerPacketParser::parseServerMessage(session, server);

	// Cliente: dois envelopes com CLIENT_STOP
	auto client = envelope({0x69}, session.xtea, 1);
	const auto second = envelope({0x69}, session.xtea, 2);
	client.insert(client.end(), second.begin(), second.end());
	ttrace::protocol::parsers::ClientPacketParser::parseClientMessage(session, client);

	const auto s = stats.snapshot();
	CHECK(s.serverPackets == 3);
	CHECK(s.clientPackets == 2);
	stats.reset();
}
