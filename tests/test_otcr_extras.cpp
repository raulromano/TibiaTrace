#include <catch2/catch_test_macros.hpp>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "appearances.pb.h"
#include "crypto/Xtea.hpp"
#include "protocol/OTClientFeatureManager.hpp"
#include "protocol/UnknownOpcodeStats.hpp"
#include "protocol/codec/SessionState.hpp"
#include "protocol/items/ItemDatabase.hpp"
#include "protocol/parsers/ServerPacketParser.hpp"
#include "web/PacketNotifier.hpp"

// Campos extras do OTClient Redemption (Canary com isOTCR, ex.: servidor ReL).
// Regressao: no login, a descricao do mapa (0x64) dava "invalid thing id" porque cada item
// traz uma string de shader (u16 tamanho) no fim e o 0x43 era lido com id de feature em u16.
// O resto da mensagem virava UNKNOWN_0xFF.

using ttrace::protocol::OTClientFeatureManager;
using ttrace::protocol::UnknownOpcodeStats;
using ttrace::protocol::codec::SessionState;

namespace {

constexpr uint8_t SERVER_ENTER_GAME = 0x0F;
constexpr uint8_t SERVER_FEATURES = 0x43;
constexpr uint8_t SERVER_MAP_DESCRIPTION = 0x64;
constexpr uint16_t GROUND_ITEM = 100;

struct Captured {
	uint8_t opcode;
	std::string name;
};

struct Capture {
	std::vector<Captured> calls;
	Capture() {
		ttrace::web::g_packetNotifier = [this](const std::string&, uint8_t opcode, const std::string& name, size_t,
		                                       const uint8_t*, size_t, const std::string&) {
			calls.push_back({opcode, name});
		};
	}
	~Capture() { ttrace::web::g_packetNotifier = nullptr; }
	Capture(const Capture&) = delete;
	Capture& operator=(const Capture&) = delete;
};

ttrace::crypto::XteaKey testKey() {
	const uint8_t bytes[16] = {9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6};
	ttrace::crypto::XteaKey key;
	key.setXteaKeys(bytes);
	return key;
}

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

// ItemDatabase minimo: um unico item de chao, sem flags que consumam bytes
void loadTinyItemDatabase() {
	tibia::protobuf::appearances::Appearances appearances;
	auto* object = appearances.add_object();
	object->set_id(GROUND_ITEM);
	object->mutable_flags()->set_bottom(true);

	const auto path = std::filesystem::temp_directory_path() / "tibiatrace_test_otcr_appearances.dat";
	{
		std::ofstream out(path, std::ios::binary | std::ios::trunc);
		REQUIRE(appearances.SerializeToOstream(&out));
	}
	REQUIRE(ttrace::protocol::items::ItemDatabase::getInstance().loadFromProtobuf(path.string()));
	std::filesystem::remove(path);
}

struct Writer {
	std::vector<uint8_t> bytes;
	void u8(uint8_t v) { bytes.push_back(v); }
	void u16(uint16_t v) {
		u8(static_cast<uint8_t>(v & 0xFF));
		u8(static_cast<uint8_t>(v >> 8));
	}
	void u32(uint32_t v) {
		u16(static_cast<uint16_t>(v & 0xFFFF));
		u16(static_cast<uint16_t>(v >> 16));
	}
	void str(const std::string& s) {
		u16(static_cast<uint16_t>(s.size()));
		bytes.insert(bytes.end(), s.begin(), s.end());
	}
};

// 0x64 em z=7: 8 andares x 18 x 14 = 2016 tiles. O primeiro tem chao + criatura,
// o resto vai em marcadores de pulo (0xFF00 | n).
std::vector<uint8_t> mapDescription(bool otcr) {
	Writer w;
	w.u8(SERVER_MAP_DESCRIPTION);
	w.u16(1000);
	w.u16(1000);
	w.u8(7);

	// Item de chao (Canary AddItem): id e, em OTCR, o shader
	w.u16(GROUND_ITEM);
	if (otcr) {
		w.str("item_outline");
	}

	// Criatura desconhecida (Canary AddCreature, 0x61)
	w.u16(0x61);
	w.u32(0);           // remove
	w.u32(0x40000001);  // id
	w.u8(1);            // monstro
	w.str("Rat");
	w.u8(100);  // vida
	w.u8(2);    // direcao
	w.u16(21);  // lookType
	w.u8(0);
	w.u8(0);
	w.u8(0);
	w.u8(0);
	w.u8(0);    // cabeca, corpo, pernas, pes, addons
	w.u16(0);   // mount
	if (otcr) {  // asa, aura, efeito, shader do outfit
		w.u16(3);
		w.u16(4);
		w.u16(5);
		w.str("outfit_glow");
	}
	w.u8(0);    // luz nivel
	w.u8(0);    // luz cor
	w.u16(80);  // velocidade
	w.u8(0);    // icones
	w.u8(0);    // skull
	w.u8(0);    // shield
	w.u8(0);    // emblema
	w.u8(1);    // tipo 2 (monstro)
	w.u8(0);    // balao de fala
	w.u8(0);    // marca
	w.u8(0);    // inspecao
	w.u8(1);    // nao atravessavel
	if (otcr) {
		w.str("creature_shader");
		w.u8(2);  // attached effects
		w.u16(7);
		w.u16(8);
	}

	// Fim do primeiro tile + 255 vazios, depois blocos de 256 ate fechar 2016
	w.u16(0xFFFF);
	for (int i = 0; i < 6; ++i) {
		w.u16(0xFFFF);
	}
	w.u16(0xFF00 | 223);
	return w.bytes;
}

std::vector<uint8_t> otcrFeatures() {
	// Canary sendOTCRFeatures: u16 quantidade, depois (u8 id, u8 ligado)
	Writer w;
	w.u8(SERVER_FEATURES);
	w.u16(4);
	for (uint8_t id : {uint8_t{101}, uint8_t{102}, uint8_t{103}, uint8_t{118}}) {
		w.u8(id);
		w.u8(1);
	}
	return w.bytes;
}

}  // namespace

TEST_CASE("OTCR: 0x43 liga as features e a descricao do mapa com shaders parseia inteira", "[parser][otcr]") {
	loadTinyItemDatabase();
	OTClientFeatureManager::getInstance().reset();
	UnknownOpcodeStats::instance().reset();
	Capture capture;
	SessionState session = makeSession();

	auto payload = otcrFeatures();
	const auto map = mapDescription(true);
	payload.insert(payload.end(), map.begin(), map.end());
	payload.push_back(SERVER_ENTER_GAME);

	const auto envelope = makeEnvelope(payload, session.xtea, 1);
	const size_t consumed = ttrace::protocol::parsers::ServerPacketParser::parseServerMessage(session, envelope);
	CHECK(consumed == envelope.size());

	using ttrace::protocol::enums::OTClientFeature;
	auto& features = OTClientFeatureManager::getInstance();
	CHECK(features.isFeatureEnabled(OTClientFeature::OTC_GameItemShader));
	CHECK(features.isFeatureEnabled(OTClientFeature::OTC_GameCreatureShader));
	CHECK(features.isFeatureEnabled(OTClientFeature::OTC_GameCreatureAttachedEffect));
	CHECK(features.isFeatureEnabled(OTClientFeature::OTC_GameWingsAurasEffectsShader));
	CHECK(features.getEnabledCount() == 4);

	REQUIRE(capture.calls.size() == 3);
	CHECK(capture.calls[0].opcode == SERVER_FEATURES);
	CHECK(capture.calls[1].opcode == SERVER_MAP_DESCRIPTION);
	CHECK(capture.calls[2].opcode == SERVER_ENTER_GAME);
	CHECK(UnknownOpcodeStats::instance().total(ttrace::protocol::PacketDirection::Server) == 0);

	features.reset();
}

TEST_CASE("OTCR: sem 0x43 o protocolo vanilla continua igual", "[parser][otcr]") {
	loadTinyItemDatabase();
	OTClientFeatureManager::getInstance().reset();
	UnknownOpcodeStats::instance().reset();
	Capture capture;
	SessionState session = makeSession();

	auto payload = mapDescription(false);
	payload.push_back(SERVER_ENTER_GAME);

	const auto envelope = makeEnvelope(payload, session.xtea, 1);
	const size_t consumed = ttrace::protocol::parsers::ServerPacketParser::parseServerMessage(session, envelope);
	CHECK(consumed == envelope.size());

	REQUIRE(capture.calls.size() == 2);
	CHECK(capture.calls[0].opcode == SERVER_MAP_DESCRIPTION);
	CHECK(capture.calls[1].opcode == SERVER_ENTER_GAME);
	CHECK(UnknownOpcodeStats::instance().total(ttrace::protocol::PacketDirection::Server) == 0);
}
