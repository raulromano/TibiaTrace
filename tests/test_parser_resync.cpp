#include <catch2/catch_test_macros.hpp>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "crypto/Xtea.hpp"
#include "protocol/UnknownOpcodeStats.hpp"
#include "protocol/codec/SessionState.hpp"
#include "protocol/parsers/ClientPacketParser.hpp"
#include "protocol/parsers/ServerPacketParser.hpp"
#include "web/PacketNotifier.hpp"

using ttrace::protocol::PacketDirection;
using ttrace::protocol::UnknownOpcodeStats;
using ttrace::protocol::codec::SessionState;

namespace {

constexpr uint8_t SERVER_ENTER_GAME = 0x0F;  // Conhecido, sem payload
constexpr uint8_t CLIENT_STOP = 0x69;        // Conhecido, sem payload
constexpr uint8_t UNKNOWN_OPCODE = 0x01;     // Nao existe em nenhum dos enums

struct Notified {
	std::string direction;
	uint8_t opcode;
	std::string name;
	std::vector<uint8_t> payload;
};

ttrace::crypto::XteaKey testKey() {
	const uint8_t bytes[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
	ttrace::crypto::XteaKey key;
	key.setXteaKeys(bytes);
	return key;
}

// Monta o envelope 14.05+: [u16 blocos][u32 seq][XTEA([padding][payload][padding bytes])]
std::vector<uint8_t> makeEnvelope(const std::vector<uint8_t>& payload, const ttrace::crypto::XteaKey& key,
                                  uint32_t sequence) {
	const size_t inner = 1 + payload.size();
	const size_t padding = (8 - (inner % 8)) % 8;
	std::vector<uint8_t> data(inner + padding, 0);
	data[0] = static_cast<uint8_t>(padding);
	std::copy(payload.begin(), payload.end(), data.begin() + 1);
	ttrace::crypto::xteaEncrypt(data.data(), data.size(), key);

	const auto blocks = static_cast<uint16_t>(data.size() / 8);
	std::vector<uint8_t> out = {
	    static_cast<uint8_t>(blocks & 0xFF),           static_cast<uint8_t>(blocks >> 8),
	    static_cast<uint8_t>(sequence & 0xFF),         static_cast<uint8_t>((sequence >> 8) & 0xFF),
	    static_cast<uint8_t>((sequence >> 16) & 0xFF), static_cast<uint8_t>((sequence >> 24) & 0x7F)};
	out.insert(out.end(), data.begin(), data.end());
	return out;
}

SessionState makeSession() {
	SessionState session;
	session.firstMessageServerToClient = false;
	session.firstMessageClientToServer = false;
	session.encryptionXteaEnabled = true;
	session.xtea = testKey();
	return session;
}

// Instala um notifier que guarda tudo e o remove ao sair do escopo
struct NotifierCapture {
	std::vector<Notified> calls;

	NotifierCapture() {
		ttrace::web::g_packetNotifier = [this](const std::string& direction, uint8_t opcode, const std::string& name,
		                                       size_t, const uint8_t* data, size_t len, const std::string&) {
			calls.push_back({direction, opcode, name, std::vector<uint8_t>(data, data + len)});
		};
	}

	~NotifierCapture() { ttrace::web::g_packetNotifier = nullptr; }

	NotifierCapture(const NotifierCapture&) = delete;
	NotifierCapture& operator=(const NotifierCapture&) = delete;
};

}  // namespace

TEST_CASE("Servidor: opcode conhecido e parseado e o desconhecido seguinte vira entrada unknown", "[parser][resync]") {
	UnknownOpcodeStats::instance().reset();
	NotifierCapture capture;
	SessionState session = makeSession();

	// Uma mensagem com dois pacotes: ENTER_GAME (sem payload) e um opcode desconhecido com 3 bytes
	const std::vector<uint8_t> payload = {SERVER_ENTER_GAME, UNKNOWN_OPCODE, 0xDE, 0xAD, 0xBE};
	const auto envelope = makeEnvelope(payload, session.xtea, 7);

	const size_t consumed = ttrace::protocol::parsers::ServerPacketParser::parseServerMessage(session, envelope);

	// A mensagem inteira foi consumida (nada travado esperando bytes)
	CHECK(consumed == envelope.size());

	REQUIRE(capture.calls.size() == 2);
	CHECK(capture.calls[0].direction == "server");
	CHECK(capture.calls[0].opcode == SERVER_ENTER_GAME);
	CHECK(capture.calls[0].name == "SERVER_ENTER_GAME");

	CHECK(capture.calls[1].direction == "server");
	CHECK(capture.calls[1].opcode == UNKNOWN_OPCODE);
	CHECK(capture.calls[1].name == "UNKNOWN_0x01");
	// O restante da mensagem (opcode incluso) e entregue como esta, sem adivinhar tamanho
	CHECK(capture.calls[1].payload == std::vector<uint8_t>{UNKNOWN_OPCODE, 0xDE, 0xAD, 0xBE});

	const auto entry = UnknownOpcodeStats::instance().get(PacketDirection::Server, UNKNOWN_OPCODE);
	CHECK(entry.count == 1);
	CHECK(entry.bytes == 4);
	CHECK(UnknownOpcodeStats::instance().total(PacketDirection::Server) == 1);
	CHECK(UnknownOpcodeStats::instance().total(PacketDirection::Client) == 0);
}

TEST_CASE("Cliente: pacote desconhecido nao interrompe os pacotes seguintes", "[parser][resync]") {
	UnknownOpcodeStats::instance().reset();
	NotifierCapture capture;
	SessionState session = makeSession();

	// No cliente cada pacote vem no proprio envelope; os dois chegam no mesmo chunk TCP
	auto chunk = makeEnvelope({CLIENT_STOP}, session.xtea, 1);
	const auto unknown = makeEnvelope({UNKNOWN_OPCODE, 0x11, 0x22}, session.xtea, 2);
	const auto stopAgain = makeEnvelope({CLIENT_STOP}, session.xtea, 3);
	chunk.insert(chunk.end(), unknown.begin(), unknown.end());
	chunk.insert(chunk.end(), stopAgain.begin(), stopAgain.end());

	const auto result = ttrace::protocol::parsers::ClientPacketParser::parseClientMessage(session, chunk);
	CHECK_FALSE(result.has_value());  // So a primeira mensagem devolve buffer modificado

	REQUIRE(capture.calls.size() == 3);
	CHECK(capture.calls[0].opcode == CLIENT_STOP);
	CHECK(capture.calls[0].name == "CLIENT_STOP");
	CHECK(capture.calls[1].direction == "client");
	CHECK(capture.calls[1].name == "UNKNOWN_0x01");
	CHECK(capture.calls[1].payload == std::vector<uint8_t>{UNKNOWN_OPCODE, 0x11, 0x22});
	CHECK(capture.calls[2].opcode == CLIENT_STOP);

	CHECK(UnknownOpcodeStats::instance().get(PacketDirection::Client, UNKNOWN_OPCODE).count == 1);
}

TEST_CASE("UnknownOpcodeStats serializa por direcao e opcode", "[parser][resync]") {
	auto& stats = UnknownOpcodeStats::instance();
	stats.reset();
	stats.record(PacketDirection::Server, 0xAB, 10);
	stats.record(PacketDirection::Server, 0xAB, 5);
	stats.record(PacketDirection::Client, 0x02, 3);

	const auto json = stats.toJson();
	CHECK(json["server"]["total"] == 2);
	REQUIRE(json["server"]["opcodes"].size() == 1);
	CHECK(json["server"]["opcodes"][0]["opcode"] == 0xAB);
	CHECK(json["server"]["opcodes"][0]["hex"] == "0xAB");
	CHECK(json["server"]["opcodes"][0]["count"] == 2);
	CHECK(json["server"]["opcodes"][0]["bytes"] == 15);
	CHECK(json["client"]["total"] == 1);
	stats.reset();
	CHECK(stats.toJson()["server"]["total"] == 0);
}
