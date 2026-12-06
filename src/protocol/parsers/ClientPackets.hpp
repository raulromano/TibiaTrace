#pragma once

#include <algorithm>
#include <cstdint>
#include <format>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <syncstream>
#include <unordered_set>
#include <vector>

#include "crypto/Xtea.hpp"
#include "extractor/assets/AssetDataProvider.hpp"
#include "protocol/OTClientFeatureManager.hpp"
#include "protocol/TrafficStats.hpp"
#include "protocol/UnknownOpcodeStats.hpp"
#include "protocol/enums/ClientOpcodeConfig.hpp"
#include "protocol/enums/ClientOpcodes.hpp"
#include "protocol/enums/OTClientFeatures.hpp"
#include "protocol/enums/ProtocolDefinitions.hpp"
#include "protocol/items/ItemDatabase.hpp"
#include "protocol/parsers/ClientPacketParser.hpp"
#include "protocol/parsers/NetworkMessage.hpp"
#include "utils/Common.hpp"
#include "utils/Constants.hpp"
#include "utils/Redact.hpp"

// Nota: o range do magic_enum (0-255) e configurado em pch.hpp antes de incluir magic_enum.hpp
// Isso permite que o magic_enum reconheca todos os opcodes do Tibia (0x00 - 0xFF)
#include <magic_enum.hpp>

#include "web/PacketNotifier.hpp"

// ============================================================================
// Infraestrutura de Log Colorido (sem spdlog)
// ============================================================================

#ifdef _WIN32
#include <windows.h>

inline void enableVirtualTerminalColors() {
	HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
	if (hOut == INVALID_HANDLE_VALUE)
		return;

	DWORD dwMode = 0;
	if (!GetConsoleMode(hOut, &dwMode))
		return;

	dwMode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
	SetConsoleMode(hOut, dwMode);
}
#else
inline void enableVirtualTerminalColors() { /* sem operacao no Unix */ }
#endif

namespace {
// Codigos de cor ANSI
static constexpr std::string_view CYAN = "\x1b[36m";
static constexpr std::string_view RED = "\x1b[31m";
static constexpr std::string_view YELLOW = "\x1b[33m";
static constexpr std::string_view RESET = "\x1b[0m";

// Auxiliares de log colorido baseados em RAII (com TeeOStream para captura do dashboard web)
struct CyanLog {
	std::osyncstream m_syncOut;
	ttrace::web::TeeOStream out;

	explicit CyanLog(std::ostream& os = std::cout) : m_syncOut(os), out{m_syncOut} { m_syncOut << CYAN; }

	~CyanLog() {
		m_syncOut << RESET << '\n';
		if (ttrace::web::g_capturingSummary) {
			ttrace::web::g_summaryCapture << '\n';
		}
	}
};

struct RedLog {
	std::osyncstream m_syncOut;
	ttrace::web::TeeOStream out;

	explicit RedLog(std::ostream& os = std::cout) : m_syncOut(os), out{m_syncOut} { m_syncOut << RED; }

	~RedLog() {
		m_syncOut << RESET << '\n';
		if (ttrace::web::g_capturingSummary) {
			ttrace::web::g_summaryCapture << '\n';
		}
	}
};

struct YellowLog {
	std::osyncstream m_syncOut;
	ttrace::web::TeeOStream out;

	explicit YellowLog(std::ostream& os = std::cout) : m_syncOut(os), out{m_syncOut} { m_syncOut << YELLOW; }

	~YellowLog() {
		m_syncOut << RESET << '\n';
		if (ttrace::web::g_capturingSummary) {
			ttrace::web::g_summaryCapture << '\n';
		}
	}
};
}  // namespace

// ============================================================================

using ttrace::utils::constants::OPENTIBIASERVER_TYPE;

using ttrace::protocol::Position;
using ttrace::protocol::enums::BugCategory;
using ttrace::protocol::enums::ClientOpcode;
using ttrace::protocol::enums::CyclopediaCharacterInfoTypeEnums;
using ttrace::protocol::enums::Direction;
using ttrace::protocol::enums::FightMode_t;
using ttrace::protocol::enums::GameStoreActionType;
using ttrace::protocol::enums::HighscoreType_t;
using ttrace::protocol::enums::InspectionType_t;
using ttrace::protocol::enums::ObjectCategory_t;
using ttrace::protocol::enums::PartyAnalyzerAction_t;
using ttrace::protocol::enums::PreyAction_t;
using ttrace::protocol::enums::QuickLootFilter_t;
using ttrace::protocol::enums::ResourceTypes;
using ttrace::protocol::enums::SpeakClasses;
using ttrace::protocol::enums::TaskBoardEnums;
using ttrace::protocol::enums::WeaponProficiency_t;
using ttrace::protocol::parsers::NetworkMessage;

namespace enums = ttrace::protocol::enums;

namespace {

////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// HELPERS
////////////////////////////////////////////////////////////////////////////////////////////////////////////////

// Cache para evitar logar o mesmo erro de pacote multiplas vezes
// Usa um hash simples de opcode + primeiros 16 bytes + tamanho
static std::unordered_set<size_t>& getClientLoggedPacketsCache() {
	static std::unordered_set<size_t> cache;
	return cache;
}

static size_t computeClientPacketHash(const uint8_t* data, size_t len, uint8_t opcode) {
	size_t hash = std::hash<uint8_t>{}(opcode);
	hash ^= std::hash<size_t>{}(len) << 1;
	// Hash dos primeiros 16 bytes
	for (size_t i = 0; i < std::min(len, size_t(16)); ++i) {
		hash ^= std::hash<uint8_t>{}(data[i]) << ((i % 8) + 2);
	}
	return hash;
}

bool logException(NetworkMessage& msg, const std::exception& exception) {
	if constexpr (!ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
		return false;
	}

	// Verifica se ja logamos este pacote exato
	size_t packetHash = computeClientPacketHash(msg.getBufferData(), msg.getLength(), msg.getOpcode());
	auto& cache = getClientLoggedPacketsCache();

	if (cache.contains(packetHash)) {
		// Ja logamos este pacote, pular
		return false;
	}

	// Adiciona ao cache (limita tamanho do cache para evitar crescimento de memoria)
	if (cache.size() > 1000) {
		cache.clear();
	}
	cache.insert(packetHash);

	YellowLog log;
	log.out << std::format("[CLIENT][{}] Exception: {} at pos {}/{}", msg.getOpcodeName(), exception.what(),
	                       msg.getBufferPosition(), msg.getLength());

	// Analise profissional de bytes mostrando todas as interpretacoes possiveis
	// Mostra do inicio do pacote ate o fim da mensagem, marcando a posicao do erro
	ttrace::utils::common::analyzePacketBytes(
	    "warn",
	    std::format("[CLIENT][{}] PARSE ERROR (failed at pos {})", msg.getOpcodeName(), msg.getBufferPosition()).c_str(),
	    msg.getFullMessageData(), msg.getFullMessageLength(),
	    msg.getCurrentPacketOffset(),  // Posicao de inicio do pacote na mensagem completa
	    msg.getBufferPosition()        // Posicao do erro
	);

	return false;
}

inline void parseNoPayload(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		CyanLog log;
		log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// PARSERS
////////////////////////////////////////////////////////////////////////////////////////////////////////////////

void clientSendPendingGame(NetworkMessage& msg, bool printLog = true,
                           ttrace::protocol::codec::SessionState* session = nullptr) {
	try {
		uint16_t operatingSystem = msg.getU16();
		uint16_t protocolVersion = msg.getU16();
		uint32_t clientVersion = msg.getU32();
		std::string clientVersionString = msg.getString();
		std::string assetHashIdentifier = msg.getString();
		uint8_t gamePreviewState = msg.getU8();

		// Bloco RSA comeca aqui - NetworkMessage vai lancar excecao se dados insuficientes
		uint8_t byteRsa = msg.getU8();
		if (byteRsa != 0) {
			if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
				YellowLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {} - Invalid RSA byte at pos {}", msg.getOpcode(),
				                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), msg.getBufferPosition());
			}
			return;
		}

		// Chave XTEA da sessao (4 x u32): pulada, nunca exibida
		msg.skipBytes(16);

		bool isGameMaster = msg.getBool();
		std::string sessionKey = msg.getString();

		std::string linuxString1, linuxString2;
		if (operatingSystem == 4) {  // CLIENTOS_NEW_LINUX
			linuxString1 = msg.getString();
			linuxString2 = msg.getString();
		}

		std::string characterName = msg.getString();

		// Armazena o nome do personagem no estado da sessao para renomear o arquivo .oxr
		if (session) {
			session->characterName = characterName;
		}

		uint32_t timeStamp = msg.getU32();
		uint8_t randNumber = msg.getU8();

		std::string otclientV8String;
		uint16_t otclientV8Version = 0;
		if (msg.canRead(2)) {
			uint16_t peekLen = msg.peekU16();
			if (msg.canRead(2 + peekLen)) {
				otclientV8String = msg.getString();
				if (otclientV8String == "OTCv8" && msg.canRead(2)) {
					otclientV8Version = msg.getU16();
				}
			}
		}

		// Pular bytes restantes de padding RSA (o bloco RSA tem 128 bytes, mas os dados uteis sao menores)
		if (msg.remaining() > 0) {
			msg.skipBytes(msg.remaining());
		}

		if (printLog) {
			CyanLog log;
			log.out << std::format(
			    "[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			    "\n--- operatingSystem: {} protocolVersion: {} clientVersion: {} clientVersionString: '{}', "
			    "\n--- assetHashIdentifier: '{}', gamePreviewState: {}, XTEA Keys: {}, "
			    "isGameMaster: = {}, "
			    "\n--- sessionKey = '{}', linuxString1 = '{}', linuxString2 = '{}', characterName = '{}', "
			    "\n--- timeStamp: = {}, randNumber: = {}, otclientV8String: = '{}', otclientV8Version: = {}",
			    msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), operatingSystem,
			    protocolVersion, clientVersion, clientVersionString, assetHashIdentifier, gamePreviewState,
			    ttrace::utils::redact::MASK, isGameMaster ? "true" : "false", ttrace::utils::redact::redactSecret(sessionKey),
			    linuxString1, linuxString2, characterName, timeStamp, randNumber, otclientV8String, otclientV8Version);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendCheckClient(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t size = msg.getU32();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {} [NAO CATALOGADO NO TFS E NO CANARY]"
			                       "\n--- size: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), size);
		}

		for (uint32_t i = 0; i < size; ++i) {
			uint8_t unknown = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- unknown: {}", unknown);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendAutoWalk(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t numdirs = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
			                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

		if (numdirs == 0 || (msg.getBufferPosition() + numdirs) != (msg.getLength() + 6)) {
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- Invalid structure");
			}
		}

		// Nota: o cliente envia o path em ordem reversa (ultimo passo primeiro)
		// Iteramos de tras pra frente para reconstruir a ordem cronologica correta
		std::vector<Direction> path;
		path.resize(numdirs, Direction::DIRECTION_NORTH);

		for (size_t i = numdirs; i > 0; --i) {
			uint8_t rawdir = msg.getU8();
			switch (rawdir) {
			case 1:
				path[i - 1] = Direction::DIRECTION_EAST;
				break;
			case 2:
				path[i - 1] = Direction::DIRECTION_NORTHEAST;
				break;
			case 3:
				path[i - 1] = Direction::DIRECTION_NORTH;
				break;
			case 4:
				path[i - 1] = Direction::DIRECTION_NORTHWEST;
				break;
			case 5:
				path[i - 1] = Direction::DIRECTION_WEST;
				break;
			case 6:
				path[i - 1] = Direction::DIRECTION_SOUTHWEST;
				break;
			case 7:
				path[i - 1] = Direction::DIRECTION_SOUTH;
				break;
			case 8:
				path[i - 1] = Direction::DIRECTION_SOUTHEAST;
				break;
			default:
				break;
			}
		}

		if (printLog) {
			CyanLog log;
			log.out << std::format("--- directions: {} (path order: last-to-first -> reversed to chronological)", numdirs);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendTutorialChangeVocation(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t newVocation = msg.getU8();
		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- newVocation: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), newVocation);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendTeleport(NetworkMessage& msg, bool printLog = true) {
	try {
		Position position = msg.getPosition();
		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- to: ({},{},{})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), position.x,
			                       position.y, position.z);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// CLIENT_START_OFFLINE_TRAINING // 0x74 // 116
// Canary 15.24: parseStartOfflineTraining - enviado quando o jogador escolhe
// uma skill no dialogo de multi offline training (opcode server 0x1B).
// Layout: skillType(u8)  // 0=Fist, 1=Club, 2=Sword, 3=Axe, 4=Distance, 5=Magic
void clientSendStartOfflineTraining(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t skillType = msg.getU8();

		if (printLog) {
			const char* skillName = skillType == 0   ? "Fist"
			                        : skillType == 1 ? "Club"
			                        : skillType == 2 ? "Sword"
			                        : skillType == 3 ? "Axe"
			                        : skillType == 4 ? "Distance"
			                        : skillType == 5 ? "Magic"
			                                         : "Unknown";

			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- skillType: {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       static_cast<unsigned>(skillType), skillName);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// CLIENT_CLIENT_VERIFICATION // 0x44 // 68
// TFS paulistinha: parseClientVerification - usado quando o servidor exige um identificador customizado
// do client (proteção contra clients não-oficiais). O servidor responde com o identificador customizado
// do servidor (msg.addByte(0x44); msg.addString(...))
void clientSendClientVerification(NetworkMessage& msg, bool printLog = true) {
	try {
		std::string clientIdentifier = msg.getString();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- clientIdentifier: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       clientIdentifier);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// CLIENT_CONTAINER_FILTERS // 0x75 // 117
// TFS paulistinha: parseContainerFilters - ordenacao/filtros de containers abertos
// Layout: cid(u8) + moveToObtainContainers(u8) + index(u8) + containersFirst(u8)
//         nestedContainers: condicional - se moveToObtainContainers==1 e index==1, vale 1 (sem byte)
//         caso contrario, le um u8.
//         manualSort(u8)
void clientSendContainerFilters(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t cid = msg.getU8();
		uint8_t moveToObtainContainers = msg.getU8();
		uint8_t index = msg.getU8();
		uint8_t containersFirst = msg.getU8();
		uint8_t nestedContainers = (moveToObtainContainers == 1 && index == 1) ? 1 : msg.getU8();
		uint8_t manualSort = msg.getU8();

		// Mapeamento do index para o tipo de ordenacao (CONTAINER_SORT_*)
		const char* sortMode = "?";
		switch (index) {
		case 0:
			sortMode = "ASC_BY_NAME";
			break;
		case 1:
			sortMode = "DESC_BY_NAME";
			break;
		case 2:
			sortMode = "ASC_BY_WEIGHT";
			break;
		case 3:
			sortMode = "DESC_BY_WEIGHT";
			break;
		case 4:
			sortMode = "ASC_BY_EXPIRY";
			break;
		case 5:
			sortMode = "DESC_BY_EXPIRY";
			break;
		case 6:
			sortMode = "ASC_BY_STACK_SIZE";
			break;
		case 7:
			sortMode = "DESC_BY_STACK_SIZE";
			break;
		default:
			break;
		}

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- cid: {} sortIndex: {} ({}) moveToObtainContainers: {} containersFirst: {} "
			                       "nestedContainers: {} manualSort: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), cid, index,
			                       sortMode, moveToObtainContainers, containersFirst, nestedContainers, manualSort);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendEquipItem(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t itemId = msg.getU16();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		uint8_t upgradeClass = db.getUpgradeClassification(itemId);
		std::string itemNameDatabase = db.getItemName(itemId);

		uint8_t tier = 0;
		if (upgradeClass > 0) {
			tier = msg.getU8();
		}

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n --- itemId: {} (itemNameDatabase: '{}') tier: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemId,
			                       itemNameDatabase, tier);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// CLIENT_MOVE_ITEM // 0x78 // 120 // REVISADO VERSION 1511
void clientSendMoveItem(NetworkMessage& msg, bool printLog = true) {
	try {
		Position fromPos = msg.getPosition();
		uint16_t itemId = msg.getU16();
		uint8_t fromStackPos = msg.getU8();
		Position toPos = msg.getPosition();
		uint8_t count = msg.getU8();

		bool useManualSort = msg.getBool();  // nao existe no canary e no TFS

		if (printLog) {
			auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
			std::string itemNameDatabase = db.getItemName(itemId);

			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- itemId {} (itemNameDatabase: '{}') from ({},{},{}) fromStackPos: {} to: ({},{},{}) "
			                       "count: {}, useManualSort: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemId,
			                       itemNameDatabase, fromPos.x, fromPos.y, fromPos.z, fromStackPos, toPos.x, toPos.y, toPos.z,
			                       count, useManualSort ? "true" : "false");
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// CLIENT_INSPECT_NPC_TRADE // 0x79 // 121 // REVISADO VERSION 1511
void clientSendInspectNpcTrade(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t itemId = msg.getU16();
		uint8_t itemCount = msg.getU8();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- itemId: {} (itemNameDatabase: '{}') itemCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemId,
			                       itemNameDatabase, itemCount);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendBuyItem(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t itemId = msg.getU16();
		uint8_t itemCount = msg.getU8();
		uint16_t amount = msg.getU16();
		bool ignoreCap = msg.getU8() != 0;
		bool inBackpacks = msg.getU8() != 0;

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			CyanLog log;
			log.out << std::format(
			    "[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			    "\n--- itemId: {} (itemNameDatabase: '{}') itemCount: {} amount: {} ignoreCap: {} inBackpacks: {}",
			    msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemId, itemNameDatabase,
			    itemCount, amount, ignoreCap, inBackpacks);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendSellItem(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t itemId = msg.getU16();
		uint8_t itemCount = msg.getU8();

		if (itemCount == 0) {
			if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
				YellowLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "Invalid itemCount 0",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
			}
			return;
		}

		uint16_t amount = msg.getU16();
		bool ignoreEquipped = msg.getBool();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- itemId: {} (itemNameDatabase: '{}') itemCount: {} amount: {} ignoreEquipped: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemId,
			                       itemNameDatabase, itemCount, amount, ignoreEquipped ? "true" : "false");
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendRequestTrade(NetworkMessage& msg, bool printLog = true) {
	try {
		Position pos = msg.getPosition();
		uint16_t itemId = msg.getU16();
		uint8_t stackPos = msg.getU8();
		uint32_t playerId = msg.getU32();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- pos: ({},{},{}), itemId: {} (itemNameDatabase: '{}'), stackPos: {} playerId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), pos.x, pos.y,
			                       pos.z, itemId, itemNameDatabase, stackPos, playerId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendInspectTrade(NetworkMessage& msg, bool printLog = true) {
	try {
		bool counterOffer = (msg.getU8() == 0x01);
		uint8_t index = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- counterOffer: {} index: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), counterOffer,
			                       index);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendFriendSystemAction(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t state = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- state: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), state);
		}

		// Campo condicional para o estado 0x0E (definir titulo)
		if (state == 0x0E) {
			uint8_t titleId = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- titleId {}", titleId);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendUseItem(NetworkMessage& msg, bool printLog = true) {
	try {
		Position pos = msg.getPosition();
		uint16_t itemId = msg.getU16();
		uint8_t stackPos = msg.getU8();
		uint8_t index = msg.getU8();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- pos: ({},{},{}), itemId: {} (itemNameDatabase: '{}'), stackPos: {} index: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), pos.x, pos.y,
			                       pos.z, itemId, itemNameDatabase, stackPos, index);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendUseItemWith(NetworkMessage& msg, bool printLog = true) {
	try {
		Position fromPos = msg.getPosition();
		uint16_t fromItemId = msg.getU16();
		uint8_t fromStackPos = msg.getU8();
		Position toPos = msg.getPosition();
		uint16_t toItemId = msg.getU16();
		uint8_t toStackPos = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- from ({},{},{}) fromItemId: {} fromStackPos: {}"
			                       "\n--- to: ({},{},{}) toItemId: {} toStackPos: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), fromPos.x,
			                       fromPos.y, fromPos.z, fromItemId, fromStackPos, toPos.x, toPos.y, toPos.z, toItemId,
			                       toStackPos);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendUseOnCreature(NetworkMessage& msg, bool printLog = true) {
	try {
		Position fromPos = msg.getPosition();
		uint16_t itemId = msg.getU16();
		uint8_t fromStackPos = msg.getU8();
		uint32_t creatureId = msg.getU32();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			CyanLog log;
			log.out << std::format(
			    "[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			    "\n--- fromPos: ({},{},{}) item: {} (itemNameDatabase: '{}') fromStackPos: {} creatureId: {}",
			    msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), fromPos.x, fromPos.y, fromPos.z,
			    itemId, itemNameDatabase, fromStackPos, creatureId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendRotateItem(NetworkMessage& msg, bool printLog = true) {
	try {
		Position pos = msg.getPosition();
		uint16_t itemId = msg.getU16();
		uint8_t stackPos = msg.getU8();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- pos: ({},{},{}) item: {} (itemNameDatabase: '{}') stackPos: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), pos.x, pos.y,
			                       pos.z, itemId, itemNameDatabase, stackPos);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendConfigureShowoffSocket(NetworkMessage& msg, bool printLog = true) {
	try {
		Position pos = msg.getPosition();
		uint16_t itemId = msg.getU16();
		uint8_t stackPos = msg.getU8();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- pos: ({},{},{}) item: {} (itemNameDatabase: '{}') stackPos: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), pos.x, pos.y,
			                       pos.z, itemId, itemNameDatabase, stackPos);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendCloseContainer(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t containerId = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- containerId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), containerId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendUpContainer(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t containerId = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- containerId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), containerId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendTextWindow(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t windowId = msg.getU32();
		std::string text = msg.getString();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- windowId: {} textLen: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), windowId,
			                       text.length());
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendHouseWindow(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t doorId = msg.getU8();
		uint32_t windowId = msg.getU32();
		std::string text = msg.getString();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- doorId: {} windowId: {} textLen: '{}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), doorId,
			                       windowId, text.length());
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendToggleWrapState(NetworkMessage& msg, bool printLog = true) {
	try {
		Position pos = msg.getPosition();
		uint16_t itemId = msg.getU16();
		uint8_t stackPos = msg.getU8();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- pos: ({},{},{}) item: {} (itemNameDatabase: '{}') stackPos: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), pos.x, pos.y,
			                       pos.z, itemId, itemNameDatabase, stackPos);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendLook(NetworkMessage& msg, bool printLog = true) {
	try {
		Position pos = msg.getPosition();
		uint16_t itemId = msg.getU16();
		uint8_t stackPos = msg.getU8();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- pos: ({},{},{}) item: {} (itemNameDatabase: '{}') stackPos: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), pos.x, pos.y,
			                       pos.z, itemId, itemNameDatabase, stackPos);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendLookCreature(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t creatureId = msg.getU32();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendQuickLoot(NetworkMessage& msg, bool printLog = true) {
	try {
		// Referencia: otclient/src/client/protocolgamesend.cpp:1639 (sendQuickLoot)
		// Layout:
		//   U8 variant (SOMENTE se version >= 1332)
		//   Position clickedPos
		//   se variant != 2:
		//     U16 itemId
		//     U8  stackPos
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		uint8_t lootType = 0;
		if (protocolVersion >= 1332) {
			lootType = msg.getU8();
		}
		Position clickedPos = msg.getPosition();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- lootType: {} clickedPos: ({},{},{})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), lootType,
			                       clickedPos.x, clickedPos.y, clickedPos.z);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		if (lootType != 2) {
			uint16_t itemId = msg.getU16();
			uint8_t stackPos = msg.getU8();

			if (printLog) {
				std::string itemNameDatabase = db.getItemName(itemId);

				CyanLog log;
				log.out << std::format("--- item: {} (itemNameDatabase: '{}') stackPos: {}", itemId, itemNameDatabase,
				                       stackPos);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// CLIENT_LOOT_CONTAINER // 0x90 // 144 // REVISADO VERSION 1511
void clientSendLootContainer(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t action = msg.getU8();

		const char* actionName = "UNKNOWN";
		switch (action) {
		case 0:
			actionName = "SET_LOOT_CONTAINER";
			break;
		case 1:
			actionName = "CLEAR_LOOT_CONTAINER";
			break;
		case 2:
			actionName = "OPEN_LOOT_CONTAINER";
			break;
		case 3:
			actionName = "SET_USE_MAIN_AS_FALLBACK";
			break;
		case 4:
			actionName = "SET_OBTAIN_CONTAINER";
			break;
		case 5:
			actionName = "CLEAR_OBTAIN_CONTAINER";
			break;
		case 6:
			actionName = "OPEN_OBTAIN_CONTAINER";
			break;
		}

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- action: {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action,
			                       actionName);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		if (action == 0 || action == 4) {
			uint8_t category = msg.getU8();
			Position pos = msg.getPosition();
			uint16_t itemId = msg.getU16();
			uint8_t stackPos = msg.getU8();

			if (printLog) {
				CyanLog log;
				std::string itemNameDatabase = db.getItemName(itemId);

				log.out << std::format("--- category {} pos: ({},{},{}) item: {} (itemNameDatabase: '{}') stackPos: {}",
				                       category, pos.x, pos.y, pos.z, itemId, itemNameDatabase, stackPos);
			}

		} else if (action == 1 || action == 2 || action == 5 || action == 6) {
			uint8_t category = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- category {}", category);
			}

		} else if (action == 3) {
			bool useMainAsFallback = msg.getBool();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- useMainAsFallback {}", useMainAsFallback ? "true" : "false");
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendQuickLootBlackWhitelist(NetworkMessage& msg, bool printLog = true) {
	try {
		auto filter = static_cast<QuickLootFilter_t>(msg.getU8());
		const uint16_t listedItems = msg.getU16();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- filter: {} listedItems: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       static_cast<uint8_t>(filter), listedItems);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		for (auto i = 0; i < listedItems; ++i) {
			uint16_t itemId = msg.getU16();

			if (printLog) {
				std::string itemNameDatabase = db.getItemName(itemId);

				CyanLog log;
				log.out << std::format("- itemId: {} (itemNameDatabase: '{}')", itemId, itemNameDatabase);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendOpenDepotSearch(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		CyanLog log;
		log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

void clientSendCloseDepotSearch(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		CyanLog log;
		log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

void clientSendDepotSearchType(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t itemId = msg.getU16();
		uint8_t tier = msg.getU8();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n --- itemId: {} (itemNameDatabase: '{}') tier: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemId,
			                       itemNameDatabase, tier);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendOpenParentContainer(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t containerId = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- containerId {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), containerId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendTalk(NetworkMessage& msg, bool printLog = true) {
	try {
		auto type = static_cast<SpeakClasses>(msg.getU8());

		std::string receiver;
		uint16_t channelId = 0;

		switch (type) {
		case SpeakClasses::TALKTYPE_PRIVATE_TO:
		case SpeakClasses::TALKTYPE_PRIVATE_RED_TO:
			receiver = msg.getString();
			break;
		case SpeakClasses::TALKTYPE_CHANNEL_Y:
		case SpeakClasses::TALKTYPE_CHANNEL_R1:
			channelId = msg.getU16();
			break;
		default:
			break;
		}

		std::string text = msg.getString();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- type: {} channelId: {} receiver: '{}' text: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       static_cast<uint8_t>(type), channelId, receiver, text);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendJoinChannel(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t channelId = msg.getU16();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- channelId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), channelId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendLeaveChannel(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t channelId = msg.getU16();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- channelId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), channelId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendPrivateChannel(NetworkMessage& msg, bool printLog = true) {
	try {
		std::string receiver = msg.getString();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- receiver: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), receiver);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendSetTactics(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t rawFightMode = msg.getU8();
		uint8_t rawChaseMode = msg.getU8();
		uint8_t rawSecureMode = msg.getU8();

		FightMode_t fightMode;
		if (rawFightMode == 1) {
			fightMode = FightMode_t::FIGHTMODE_ATTACK;
		} else if (rawFightMode == 2) {
			fightMode = FightMode_t::FIGHTMODE_BALANCED;
		} else {
			fightMode = FightMode_t::FIGHTMODE_DEFENSE;
		}

		uint8_t rawPvpMode = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- fight: {} chase: {} secure: {} pvp: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       static_cast<uint8_t>(fightMode), rawChaseMode, rawSecureMode, rawPvpMode);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendAttack(NetworkMessage& msg, bool printLog = true) {
	try {
		// Referencia: otclient/src/client/protocolgamesend.cpp:638 (sendAttack)
		// seq so e enviado quando GameAttackSeq esta ativa (version >= 860).
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		uint32_t creatureId = msg.getU32();
		uint32_t seq = 0;
		if (protocolVersion >= 860) {
			seq = msg.getU32();
		}

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {} seq: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       seq);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendFollow(NetworkMessage& msg, bool printLog = true) {
	try {
		// Referencia: otclient/src/client/protocolgamesend.cpp:648 (sendFollow)
		// seq so e enviado quando GameAttackSeq esta ativa (version >= 860).
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		uint32_t creatureId = msg.getU32();
		uint32_t seq = 0;
		if (protocolVersion >= 860) {
			seq = msg.getU32();
		}

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {} seq: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       seq);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendPartyU32Only(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t playerId = msg.getU32();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- playerId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), playerId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// CLIENT_SHARE_EXPERIENCE // 0xA8 // 168
void clientSendShareExperience(NetworkMessage& msg, bool printLog = true) {
	try {
		// Referencia: otclient/src/client/protocolgamesend.cpp:697 (sendShareExperience)
		// Layout: U8 active + (se version < 910) U8 extra zero
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		bool sharedExpActive = msg.getBool();
		if (protocolVersion < 910) {
			(void)msg.getU8();  // byte extra legacy
		}

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- sharedExpActive {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       sharedExpActive ? "true" : "false");
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendVipAdd(NetworkMessage& msg, bool printLog = true) {
	try {
		std::string name = msg.getString();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- name: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), name);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendVipRemove(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t playerId = msg.getU32();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- playerId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), playerId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendVipEdit(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t playerId = msg.getU32();
		std::string description = msg.getString();
		uint32_t icon = msg.getU32();
		uint8_t notify = msg.getU8();

		uint8_t groupCount = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- playerId: {} icon: {} notify: {} groupCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), playerId,
			                       icon, notify, groupCount);
		}

		for (auto i = 0; i < groupCount; ++i) {
			uint8_t groupId = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- groupId: {}", groupId);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendVipGroupAction(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t action = msg.getU8();  // 1 = add, 2 = edit, 3 = remove

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- action: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action);
		}

		if (action == 1) {  // VIP_GROUP_ACTION_ADD
			std::string name = msg.getString();
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- add group: '{}'", name);
			}

		} else if (action == 2) {  // VIP_GROUP_ACTION_EDIT
			uint8_t groupId = msg.getU8();
			std::string name = msg.getString();
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- edit group: {} name '{}'", groupId, name);
			}

		} else if (action == 3) {  // VIP_GROUP_ACTION_REMOVE
			uint8_t groupId = msg.getU8();
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- remove group: {}", groupId);
			}

		} else {
			if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
				YellowLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- unknown action: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action);
			}
			return;
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendSetOutfit(NetworkMessage& msg, bool printLog = true) {
	try {
		auto& otcFeatureManager = ttrace::protocol::OTClientFeatureManager::getInstance();

		uint8_t outfitType = msg.getU8();  // 0=normal, 1=experimentar outfit, 2=podio

		uint16_t lookType = msg.getU16();
		uint8_t lookHead = msg.getU8();
		uint8_t lookBody = msg.getU8();
		uint8_t lookLegs = msg.getU8();
		uint8_t lookFeet = msg.getU8();
		uint8_t lookAddons = msg.getU8();

		if (outfitType == 0) {
			// Tipo 0: Outfit normal - le mount, familiar, e opcionalmente campos OTC
			uint16_t lookMount = msg.getU16();
			uint8_t lookMountHead = msg.getU8();
			uint8_t lookMountBody = msg.getU8();
			uint8_t lookMountLegs = msg.getU8();
			uint8_t lookMountFeet = msg.getU8();
			uint8_t isMounted = msg.getU8();
			uint16_t lookFamiliar = msg.getU16();
			uint8_t isMountRandomized = msg.getU8();

			// Campos CUSTOMIZADOS do OTClient: Asas, Aura, Efeitos, Shader
			// NAO faz parte do protocolo oficial do Tibia - exclusivo de servidores customizados OTClient
			uint16_t lookWings = 0;
			uint16_t lookAura = 0;
			uint16_t lookEffects = 0;
			std::string lookShader;

			if (otcFeatureManager.isFeatureEnabled(
			        ttrace::protocol::enums::OTClientFeature::OTC_GameWingsAurasEffectsShader)) {
				lookWings = msg.getU16();
				lookAura = msg.getU16();
				lookEffects = msg.getU16();
				lookShader = msg.getString();

				if (printLog) {
					CyanLog log;
					log.out << std::format(
					    "[CLIENT] Opcode: 0x{:02X} ({}) - {}"
					    "\n--- outfitType: 0 (NORMAL), lookType: {}, colors: ({},{},{},{}), addons: {}"
					    "\n--- mount: {}, mountColors: ({},{},{},{}), isMounted: {}, familiar: {}, isMountRandomized: {}"
					    "\n--- OTC CUSTOM: wings: {}, aura: {}, effects: {}, shader: '{}'",
					    msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), lookType, lookHead,
					    lookBody, lookLegs, lookFeet, lookAddons, lookMount, lookMountHead, lookMountBody, lookMountLegs,
					    lookMountFeet, isMounted, lookFamiliar, isMountRandomized, lookWings, lookAura, lookEffects, lookShader);
				}
			} else {
				if (printLog) {
					CyanLog log;
					log.out << std::format(
					    "[CLIENT] Opcode: 0x{:02X} ({}) - {}"
					    "\n--- outfitType: 0 (NORMAL), lookType: {}, colors: ({},{},{},{}), addons: {}"
					    "\n--- mount: {}, mountColors: ({},{},{},{}), isMounted: {}, familiar: {}, isMountRandomized: {}",
					    msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), lookType, lookHead,
					    lookBody, lookLegs, lookFeet, lookAddons, lookMount, lookMountHead, lookMountBody, lookMountLegs,
					    lookMountFeet, isMounted, lookFamiliar, isMountRandomized);
				}
			}

		} else if (outfitType == 1) {
			// Tipo 1: Experimentar outfit (try outfit) - mount = 0, le u32 desconhecido
			uint32_t unknownValue = msg.getU32();

			if (printLog) {
				CyanLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- outfitType: 1 (TRY_OUTFIT), lookType: {}, colors: ({},{},{},{}), addons: {}"
				                       "\n--- unknownValue: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), lookType,
				                       lookHead, lookBody, lookLegs, lookFeet, lookAddons, unknownValue);
			}

		} else if (outfitType == 2) {
			// Tipo 2: Configuracao de podio de outfit
			Position pos = msg.getPosition();
			uint16_t itemId = msg.getU16();
			uint8_t stackPos = msg.getU8();
			uint16_t lookMount = msg.getU16();
			uint8_t lookMountHead = msg.getU8();
			uint8_t lookMountBody = msg.getU8();
			uint8_t lookMountLegs = msg.getU8();
			uint8_t lookMountFeet = msg.getU8();
			uint8_t direction = msg.getU8();
			uint8_t podiumVisible = msg.getU8();

			if (printLog) {
				auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
				std::string itemNameDatabase = db.getItemName(itemId);

				const char* dirName = "UNKNOWN";
				switch (direction) {
				case 0:
					dirName = "NORTH";
					break;
				case 1:
					dirName = "EAST";
					break;
				case 2:
					dirName = "SOUTH";
					break;
				case 3:
					dirName = "WEST";
					break;
				}

				CyanLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- outfitType: 2 (PODIUM), lookType: {}, colors: ({},{},{},{}), addons: {}"
				                       "\n--- pos: ({},{},{}) item: {} (itemNameDatabase: '{}') stackPos: {}"
				                       "\n--- mount: {}, mountColors: ({},{},{},{}), direction: {} ({}) podiumVisible: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), lookType,
				                       lookHead, lookBody, lookLegs, lookFeet, lookAddons, pos.x, pos.y, pos.z, itemId,
				                       itemNameDatabase, stackPos, lookMount, lookMountHead, lookMountBody, lookMountLegs,
				                       lookMountFeet, direction, dirName, podiumVisible);
			}

		} else {
			throw std::runtime_error(std::format("Unknown outfitType: {} (0x{:02X}) - cannot determine packet length",
			                                     static_cast<unsigned>(outfitType), outfitType));
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendMount(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t mount = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- mount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), mount);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendGetQuestLine(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t questId = msg.getU16();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- questId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), questId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendWeaponProficiency(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t weaponProficiencyType = msg.getU8();
		const WeaponProficiency_t type = static_cast<WeaponProficiency_t>(weaponProficiencyType);

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- weaponProficiencyType: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       weaponProficiencyType);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		if (type == WeaponProficiency_t::WEAPON_PROFICIENCY_ITEM_INFO) {
			uint16_t itemId = msg.getU16();

			if (printLog) {
				CyanLog log;
				std::string itemNameDatabase = db.getItemName(itemId);
				log.out << std::format("---- WEAPON_PROFICIENCY_ITEM_INFO itemId {} (itemNameDatabase: '{}')", itemId,
				                       itemNameDatabase);
			}

		} else if (type == WeaponProficiency_t::WEAPON_PROFICIENCY_LIST_INFO) {
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- WEAPON_PROFICIENCY_LIST_INFO");
			}

		} else if (type == WeaponProficiency_t::WEAPON_PROFICIENCY_RESET_PERKS) {
			uint16_t itemId = msg.getU16();

			if (printLog) {
				CyanLog log;
				std::string itemNameDatabase = db.getItemName(itemId);
				log.out << std::format("--- WEAPON_PROFICIENCY_RESET_PERKS itemId {} (itemNameDatabase: '{}')", itemId,
				                       itemNameDatabase);
			}

		} else if (type == WeaponProficiency_t::WEAPON_PROFICIENCY_APPLY_PERKS) {
			uint16_t itemId = msg.getU16();
			uint8_t sizeActivePerksList = msg.getU8();

			if (printLog) {
				CyanLog log;
				std::string itemNameDatabase = db.getItemName(itemId);
				log.out << std::format(
				    "--- WEAPON_PROFICIENCY_APPLY_PERKS itemId {} (itemNameDatabase: '{}') sizeActivePerksList {}", itemId,
				    itemNameDatabase, sizeActivePerksList);
			}

			for (auto i = 0; i < sizeActivePerksList; i++) {
				uint8_t proficiencyLevel = msg.getU8();
				uint8_t perkPosition = msg.getU8();

				if (printLog) {
					CyanLog log;
					log.out << std::format("- proficiencyLevel {} perkPosition {}", proficiencyLevel, perkPosition);
				}
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// CLIENT_BOSSTIARY_SLOT_ACTION // 0xB0 // 176
void clientSendBosstiarySlotAction(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t action = msg.getU8();
		uint32_t raceId = msg.getU32();

		if (printLog) {
			const char* actionName = "UNKNOWN";
			switch (action) {
			case 0:
				actionName = "LOCK_SLOT";
				break;
			case 1:
				actionName = "UNLOCK_SLOT";
				break;
			case 2:
				actionName = "SELECT_BOSS";
				break;
			}

			std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- action {} ({}) raceId {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action,
			                       actionName, raceId, creatureName);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendOpenStore(NetworkMessage& msg, bool printLog = true) {
	try {
		// Protocolo novo (>= 1200): payload vazio, apenas o opcode
		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
			                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendTransferCurrency(NetworkMessage& msg, bool printLog = true) {
	try {
		std::string receiver = msg.getString();
		uint32_t amount = msg.getU32();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- receiver: '{}' amount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), receiver,
			                       amount);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// CLIENT_TASK_BOARD // 0x5F // 95 // VERSION 15.20
void clientSendTaskBoard(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t taskBoardType = msg.getU8();

		const auto opt = magic_enum::enum_cast<TaskBoardEnums>(taskBoardType);
		const std::string_view taskBoardTypeName = opt ? magic_enum::enum_name(*opt) : "UNKNOWN";

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- taskBoardType: {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       taskBoardTypeName, taskBoardType);
		}

		if (taskBoardType == 0 || taskBoardType == 1 || taskBoardType == 3 || taskBoardType == 4 || taskBoardType == 6 ||
		    taskBoardType == 10) {
			return;

		} else if (taskBoardType == 2 || taskBoardType == 9) {
			uint8_t taskDificulty = msg.getU8();

			// 0 = beginner
			// 1 = adept
			// 2 = expert
			// 3 = master

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- taskDificulty: {}", taskDificulty);
			}

			return;

		} else if (taskBoardType == 5) {  // taskBoardType 5 - bounty tasks -> selected task
			uint8_t creaturePosition = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- creaturePosition: {}", creaturePosition);
			}

			return;

		} else if (taskBoardType == 7) {
			uint8_t upgradeButton = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- upgradeButton: {}", upgradeButton);
			}

			return;

		} else if (taskBoardType == 8) {  // taskBoardType 8 - delivery tasks -> deliver
			uint8_t offerPosition = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- offerPosition: {}", offerPosition);
			}

			return;

		} else if (taskBoardType == 11) {
			uint8_t unknownU8_1 = msg.getU8();
			uint8_t unknownU8_2 = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- unknownU8_1: {}, unknownU8_2: {}", unknownU8_1, unknownU8_2);
			}

			return;

		} else if (taskBoardType == 12 || taskBoardType == 13 ||
		           taskBoardType == 14) {  // // taskBoardType 5 - bounty tasks -> Unlocked Preferred List
			uint16_t slot = msg.getU16();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- slot: {}", slot + 1);
			}

			return;

		} else if (taskBoardType == 15 || taskBoardType == 16) {
			uint16_t slot = msg.getU16();
			uint16_t raceId = msg.getU16();

			if (printLog) {
				std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);

				CyanLog log;
				log.out << std::format("--- slot: {}, raceId: {} ({})", slot + 1, raceId, creatureName);
			}

			return;

		} else {
			throw std::runtime_error(
			    std::format("Unknown CLIENT_SEND_TASK_BOARD taskBoardType: {} (0x{:02X}) - cannot determine packet length",
			                static_cast<unsigned>(taskBoardType), taskBoardType));
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// CLIENT_IMBUEMENT_DURATIONS // 0x60 // 96 // REVISION 1511
void clientSendImbuementDurations(NetworkMessage& msg, bool printLog = true) {
	try {
		const bool isTrackerOpen = msg.getBool();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- isTrackerOpen {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       isTrackerOpen);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// CLIENT_IMBUEMENT_WINDOW // 0xB2 // 178 // Summer Update 2025
void clientSendImbuementWindow(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t type = msg.getU8();  // 0 = CHOICE, 1 = SELECT_ITEM, 2 = SCROLL

		const char* typeName = "UNKNOWN";
		switch (type) {
		case 0:
			typeName = "IMBUEMENT_WINDOW_CHOICE";
			break;
		case 1:
			typeName = "IMBUEMENT_WINDOW_SELECT_ITEM";
			break;
		case 2:
			typeName = "IMBUEMENT_WINDOW_SCROLL";
			break;
		}

		if (type == 1) {  // SELECT_ITEM: envia posicao + itemId + stackPos
			Position pos = msg.getPosition();
			uint16_t itemId = msg.getU16();
			uint8_t stackPos = msg.getU8();

			if (printLog) {
				auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
				std::string itemNameDatabase = db.getItemName(itemId);
				CyanLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- type: {} ({}) pos: ({},{},{}) itemId: {} (itemNameDatabase: '{}') stackPos: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), type,
				                       typeName, pos.x, pos.y, pos.z, itemId, itemNameDatabase, stackPos);
			}
		} else {
			// CHOICE (0) e SCROLL (2) nao enviam dados adicionais
			if (printLog) {
				CyanLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- type: {} ({})",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), type,
				                       typeName);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendOpenWheel(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint32_t playerId = msg.getU32();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- playerId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), playerId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendSaveWheel(NetworkMessage& msg, bool printLog = true) {
	try {
		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- Saving wheel configuration",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

		// 36 slots (WheelSlots_t enum values 1-36)
		// Ref: Canary player_wheel.cpp:1574 saveSlotPointsOnPressSaveButton
		static constexpr uint8_t WHEEL_SLOT_COUNT = 36;
		for (uint8_t slot = 0; slot < WHEEL_SLOT_COUNT; ++slot) {
			uint16_t slotPoints = msg.getU16();
			if (printLog && slotPoints > 0) {
				CyanLog log;
				log.out << std::format("--- slot[{}]: {} points", slot + 1, slotPoints);
			}
		}

		// 4 gem affinities (Green=0, Red=1, Blue=2, Purple=3)
		// Ref: Canary player_wheel.cpp:1641 WheelGemAffinity_t loop
		static constexpr const char* GEM_AFFINITY_NAMES[] = {"Green", "Red", "Blue", "Purple"};
		for (uint8_t i = 0; i < 4; ++i) {
			uint8_t hasGem = msg.getU8();
			if (hasGem) {
				uint16_t gemIndex = msg.getU16();
				if (printLog) {
					CyanLog log;
					log.out << std::format("--- gem[{}]: active, gemIndex: {}", GEM_AFFINITY_NAMES[i], gemIndex);
				}
			} else {
				if (printLog) {
					CyanLog log;
					log.out << std::format("--- gem[{}]: inactive", GEM_AFFINITY_NAMES[i]);
				}
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// CLIENT_SELECT_SPELL_AIM // 0xC8 // 200 // REVISION 1511
void clientSendSelectSpellAim(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t spellCount = msg.getU8();
		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- Configuring {} spell(s)",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), spellCount);
		}

		for (auto i = 0; i < spellCount; ++i) {
			uint16_t spellId = msg.getU16();
			bool aimType = msg.getBool();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- [{}] spellId {} aimType {}", i + 1, spellId, aimType ? "AUTO" : "MANUAL");
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendSoulSealsFight(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t raceId = msg.getU16();

		if (printLog) {
			std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- raceId: {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), raceId,
			                       creatureName);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendGetOfferDescription(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t subType = msg.getU8();
		uint16_t itemId = msg.getU16();
		uint8_t index = msg.getU8();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- itemId: {} (itemNameDatabase: '{}') subType: {} index: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemId,
			                       itemNameDatabase, subType, index);
		}

		// Nota: Canary le como U32 offerId, mas o CipSoft real envia U8 subType + U16 itemId + U8 index (4 bytes)

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendRequestStoreOffers(NetworkMessage& msg, bool printLog = true) {
	try {
		// OTClient tem multiplos tipos de requisicao de ofertas da loja:
		// - sendRequestStoreOffers: OPEN_CATEGORY + string categoria + string subcategoria + sortOrder + serviceType
		// - sendRequestStoreHome: apenas OPEN_HOME
		// - sendRequestStorePremiumBoost: OPEN_PREMIUM_BOOST + U8 flag
		// - sendRequestUsefulThings: OPEN_USEFUL_THINGS + U8 offerId
		// - sendRequestStoreOfferById: OPEN_OFFER + U32 offerId + U8 sortOrder + U8 serviceType
		// - sendRequestStoreSearch: OPEN_SEARCH + String searchText + U8 sortOrder + U8 serviceType
		uint8_t actionType = msg.getU8();

		const char* actionName = "UNKNOWN";
		switch (actionType) {
		case GameStoreActionType::OPEN_CATEGORY:
			actionName = "OPEN_CATEGORY";
			break;
		case GameStoreActionType::OPEN_HOME:
			actionName = "OPEN_HOME";
			break;
		case GameStoreActionType::OPEN_PREMIUM_BOOST:
			actionName = "OPEN_PREMIUM_BOOST";
			break;
		case GameStoreActionType::OPEN_USEFUL_THINGS:
			actionName = "OPEN_USEFUL_THINGS";
			break;
		case GameStoreActionType::OPEN_OFFER:
			actionName = "OPEN_OFFER";
			break;
		case GameStoreActionType::OPEN_SEARCH:
			actionName = "OPEN_SEARCH";
			break;
		}

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- actionType {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), actionType,
			                       actionName);
		}

		if (actionType == GameStoreActionType::OPEN_CATEGORY) {
			std::string category = msg.getString();
			std::string subcategory = msg.getString();
			uint8_t sortOrder = msg.getU8();
			uint8_t serviceType = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- category '{}' subcategory '{}' sortOrder {} serviceType {}", category, subcategory,
				                       sortOrder, serviceType);
			}

		} else if (actionType == GameStoreActionType::OPEN_HOME) {
			if (msg.remaining() >= 2) {
				uint8_t sortOrder = msg.getU8();
				uint8_t serviceType = msg.getU8();

				if (printLog) {
					CyanLog log;
					log.out << std::format("--- sortOrder {} serviceType {}", sortOrder, serviceType);
				}
			}
		} else if (actionType == GameStoreActionType::OPEN_PREMIUM_BOOST) {
			uint8_t flag = msg.getU8();
			uint8_t sortOrder = msg.getU8();
			uint8_t serviceType = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- flag {} sortOrder {} serviceType {}", flag, sortOrder, serviceType);
			}

		} else if (actionType == GameStoreActionType::OPEN_USEFUL_THINGS) {
			uint8_t subAction = msg.getU8();
			uint8_t sortOrder = msg.getU8();
			uint8_t serviceType = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- subAction {} sortOrder {} serviceType {}", subAction, sortOrder, serviceType);
			}

		} else if (actionType == GameStoreActionType::OPEN_OFFER) {
			uint32_t offerId = msg.getU32();
			uint8_t sortOrder = msg.getU8();
			uint8_t serviceType = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- offerId {} sortOrder {} serviceType {}", offerId, sortOrder, serviceType);
			}

		} else if (actionType == GameStoreActionType::OPEN_SEARCH) {
			std::string searchText = msg.getString();
			uint8_t sortOrder = msg.getU8();
			uint8_t serviceType = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- searchText '{}' sortOrder {} serviceType {}", searchText, sortOrder, serviceType);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendBuyStoreOffer(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t offerId = msg.getU32();
		uint8_t productType = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- offerId: {} productType: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), offerId,
			                       productType);
		}

		// productType determina quais dados extras seguem:
		// 0 = compra normal (sem dados extras)
		// 1 = troca de nome / nome do hireling (String newName)
		// 3 = compra de hireling (String hirelingName + U8 sex)
		if (productType == 1) {
			if (msg.remaining() > 0) {
				std::string newName = msg.getString();

				if (printLog) {
					CyanLog log;
					log.out << std::format("--- newName: '{}'", newName);
				}
			}
		} else if (productType == 3) {
			if (msg.remaining() > 0) {
				std::string hirelingName = msg.getString();
				uint8_t sex = msg.getU8();

				if (printLog) {
					CyanLog log;
					log.out << std::format("--- hirelingName: '{}' sex: {}", hirelingName, sex);
				}
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendOpenTransactionHistory(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t entriesPerPage = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- entriesPerPage {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       entriesPerPage);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendGetTransactionHistory(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t page = msg.getU32();
		uint32_t entriesPerPage = msg.getU32();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- page {} entriesPerPage {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), page,
			                       entriesPerPage);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendBrowseField(NetworkMessage& msg, bool printLog = true) {
	try {
		Position pos = msg.getPosition();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {} - pos ({},{},{})", msg.getOpcode(),
			                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), pos.x, pos.y, pos.z);
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendSeekInContainer(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t containerId = msg.getU8();
		uint16_t index = msg.getU16();
		uint8_t primaryType = msg.getU8();  // tipo de filtro do container

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- containerId: {}, index: {}, primaryType: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), containerId,
			                       index, primaryType);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendEditText(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t windowId = msg.getU32();
		std::string text = msg.getString();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- windowId: {} textLen: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), windowId,
			                       text.length());
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendEditList(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t doorId = msg.getU8();
		uint32_t windowId = msg.getU32();
		std::string text = msg.getString();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- doorId: {} windowId: {} textLen: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), doorId,
			                       windowId, text.length());
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendUpdateExivaOptions(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t containerId = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- containerId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), containerId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendApplyImbuement(NetworkMessage& msg, bool printLog = true) {
	try {
		// Referencia: otclient/src/client/protocolgamesend.cpp:1505 (sendApplyImbuement)
		// protectionCharm so e enviado quando clientVersion < 1510 (removido no Canary 15.10+)
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		uint8_t slot = msg.getU8();
		uint32_t imbuementId = msg.getU32();

		uint8_t protectionCharm = 0;
		if (protocolVersion < 1510) {
			protectionCharm = msg.getU8();
		}

		if (printLog) {
			CyanLog log;
			if (protocolVersion < 1510) {
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- slot: {} imbuementId: {} protectionCharm: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), slot,
				                       imbuementId, protectionCharm);
			} else {
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- slot: {} imbuementId: {} (protectionCharm removido em v1510+)",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), slot,
				                       imbuementId);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendClearImbuement(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t slot = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- slot {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), slot);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendMarketLeave(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		CyanLog log;
		log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

void clientSendMarketBrowse(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t browseId = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- browseId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), browseId);
		}

		if (browseId == 0) {
			// Ofertas proprias
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- type: own offers");
			}
		} else if (browseId == 1) {
			// Historico proprio
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- type: own history");
			}
		} else {
			// Navegacao de itens
			uint16_t spriteId = msg.getU16();

			// Tier opcional: se o item tem upgradeClassification > 0, o cliente envia u8 tier
			// (paridade com TFS: ItemType.classification > 0)
			auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
			uint8_t tier = 0;
			if (db.getUpgradeClassification(spriteId) > 0) {
				tier = msg.getU8();
			}

			std::string itemNameDatabase = db.getItemName(spriteId);

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- type: item sprite {} (itemNameDatabase: '{}') tier: {}", spriteId, itemNameDatabase,
				                       tier);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendMarketCreate(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t type = msg.getU8();
		uint16_t spriteId = msg.getU16();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(spriteId);

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- type: {}, sprite: {} (itemNameDatabase: '{}')",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), type,
			                       spriteId, itemNameDatabase);
		}

		// Tier opcional: paridade com TFS — se ItemType.classification > 0, le u8 tier
		uint8_t tier = 0;
		if (db.getUpgradeClassification(spriteId) > 0) {
			tier = msg.getU8();
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- Item has tier: {}", tier);
			}
		}

		uint16_t amount = msg.getU16();
		uint64_t price = msg.getU64();
		bool anonymous = msg.getBool();

		if (printLog) {
			CyanLog log;
			log.out << std::format("--- tier {}, amount {}, price {}, anonymous {}", tier, amount, price, anonymous);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendMarketCancel(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t timestamp = msg.getU32();
		uint16_t counter = msg.getU16();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- timestamp: {} counter: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), timestamp,
			                       counter);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendMarketAccept(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t timestamp = msg.getU32();
		uint16_t counter = msg.getU16();
		uint16_t amount = msg.getU16();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- timestamp: {} counter: {} amount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), timestamp,
			                       counter, amount);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendAnswerModalDialog(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t id = msg.getU32();
		uint8_t button = msg.getU8();
		uint8_t choice = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- id: {}, button: {}, choice: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), id, button,
			                       choice);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendPreyAction(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t slot = msg.getU8();
		uint8_t action = msg.getU8();

		if (printLog) {
			const char* actionName = "UNKNOWN";
			switch (action) {
			case 0:
				actionName = "LIST_ALL";
				break;
			case 1:
				actionName = "LIST_ALL_SELECTION";
				break;
			case 2:
				actionName = "BONUS_REROLL";
				break;
			case 3:
				actionName = "MONSTER_SELECTION";
				break;
			case 4:
				actionName = "MONSTER_SELECT_BY_ID";
				break;
			case 5:
				actionName = "LOCK_SLOT";
				break;
			}

			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- slot: {} action: {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), slot, action,
			                       actionName);
		}

		if (action == 2 || action == 5) {
			uint8_t index = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- index {}", index);
			}

		} else if (action == 4) {
			uint16_t raceId = msg.getU16();

			if (printLog) {
				std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);
				CyanLog log;
				log.out << std::format("--- raceId {} ({})", raceId, creatureName);
			}
		} else {
			throw std::runtime_error(std::format("Unknown action: {} (0x{:02X}) - cannot determine packet length",
			                                     static_cast<unsigned>(action), action));
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// ========================================================================
// PACOTES ADICIONAIS DO CLIENTE - SEGUINDO ESTRUTURA DO CRYSTALSERVER
// ========================================================================

void clientSendEnterGame(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		CyanLog log;
		log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

void clientSendQuitGame(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		CyanLog log;
		log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

void clientSendSecondaryLogin(NetworkMessage& msg, bool printLog = true) {
	try {
		std::string sessionKey = msg.getString();
		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- sessionKey '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       ttrace::utils::redact::redactSecret(sessionKey));
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendPerformanceMetrics(NetworkMessage& msg, bool printLog = true) {
	try {
		// CipSoft client telemetry - FPS, ping, latency metrics (not in Canary)
		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
			                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

		size_t rem = msg.remaining();
		if (rem > 0) {
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- {} remaining bytes (performance metrics data)", rem);
			}
			msg.skipBytes(rem);
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendStashWithdraw(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t action = msg.getU8();

		const char* actionName = "UNKNOWN";
		switch (action) {
		case 0:
			actionName = "STASH_ACTION_STOW_ITEM";
			break;
		case 1:
			actionName = "STASH_ACTION_STOW_CONTAINER";
			break;
		case 2:
			actionName = "STASH_ACTION_STOW_STACK";
			break;
		case 3:
			actionName = "STASH_ACTION_WITHDRAW";
			break;
		}

		switch (action) {
		case 0: {  // STASH_ACTION_STOW_ITEM: Position + u16 itemId + u8 stackpos + u8 count
			Position pos = msg.getPosition();
			uint16_t itemId = msg.getU16();
			uint8_t stackPos = msg.getU8();
			uint8_t count = msg.getU8();

			if (printLog) {
				auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
				std::string itemNameDatabase = db.getItemName(itemId);
				CyanLog log;
				log.out << std::format(
				    "[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				    "\n--- action: {} ({}) pos: ({},{},{}) itemId: {} (itemNameDatabase: '{}') stackPos: {} count: {}",
				    msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action, actionName, pos.x,
				    pos.y, pos.z, itemId, itemNameDatabase, stackPos, count);
			}
			break;
		}
		case 1:    // STASH_ACTION_STOW_CONTAINER: Position + u16 itemId + u8 stackpos
		case 2: {  // STASH_ACTION_STOW_STACK: Position + u16 itemId + u8 stackpos
			Position pos = msg.getPosition();
			uint16_t itemId = msg.getU16();
			uint8_t stackPos = msg.getU8();

			if (printLog) {
				auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
				std::string itemNameDatabase = db.getItemName(itemId);
				CyanLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- action: {} ({}) pos: ({},{},{}) itemId: {} (itemNameDatabase: '{}') stackPos: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action,
				                       actionName, pos.x, pos.y, pos.z, itemId, itemNameDatabase, stackPos);
			}
			break;
		}
		case 3: {  // STASH_ACTION_WITHDRAW: u16 itemId + u32 count + u8 stackpos
			uint16_t itemId = msg.getU16();
			uint32_t count = msg.getU32();
			uint8_t stackPos = msg.getU8();

			if (printLog) {
				auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
				std::string itemNameDatabase = db.getItemName(itemId);
				CyanLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- action: {} ({}) itemId: {} (itemNameDatabase: '{}') count: {} stackPos: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action,
				                       actionName, itemId, itemNameDatabase, count, stackPos);
			}

			if (count == 0) {
				if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
					YellowLog yellowLog;
					yellowLog.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
					                             "\n--- Warning: Invalid count of 0 for withdraw action",
					                             msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
				}
			}
			break;
		}
		default: {
			throw std::runtime_error(std::format("Unknown stash action: {} (0x{:02X}) - cannot determine packet length",
			                                     static_cast<unsigned>(action), action));
		}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendRetrieveDepotSearch(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t itemId = msg.getU16();

		// Tier opcional: se o item tem upgradeClassification > 0, o cliente envia u8 tier
		// Como nao temos acesso ao item database, verificamos se ha bytes restantes alem do type(1)
		uint8_t tier = 0;
		size_t remainingBytes = msg.getLength() - msg.getBufferPosition();
		if (remainingBytes >= 2) {  // tier(1) + type(1)
			tier = msg.getU8();
		}

		uint8_t type = msg.getU8();  // 0 = retrieve to depot, 1 = retrieve to inbox

		if (printLog) {
			auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
			std::string itemNameDatabase = db.getItemName(itemId);

			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- itemId: {} (itemNameDatabase: '{}'), tier: {}, type: {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemId,
			                       itemNameDatabase, tier, type, (type == 0 ? "DEPOT" : "INBOX"));
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendCyclopediaMonsterTracker(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t monsterRaceId = msg.getU16();
		uint8_t trackerButtonType = msg.getU8();

		if (printLog) {
			const char* action = (trackerButtonType == 1) ? "ADD" : "REMOVE";

			std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(
			    monsterRaceId);
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- raceId: {} ({}) action: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       monsterRaceId, creatureName, action);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendBestiaryRaces(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		CyanLog log;
		log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

void clientSendBestiaryOverview(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t searchType = msg.getU8();  // 0 = busca por nome de categoria, 1 = busca por lista de raceIds

		if (searchType == 1) {
			// Modo busca por lista de race IDs
			uint16_t monsterAmount = msg.getU16();

			if (printLog) {
				CyanLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- searchType: 1 (RACE_ID_LIST), monsterAmount: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
				                       monsterAmount);
			}

			for (uint16_t i = 0; i < monsterAmount; ++i) {
				uint16_t raceId = msg.getU16();

				if (printLog) {
					std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);
					CyanLog log;
					log.out << std::format("--- [{}] raceId: {} ({})", i + 1, raceId, creatureName);
				}
			}
		} else {
			// Modo busca por nome de categoria (searchType == 0)
			std::string categoryName = msg.getString();

			if (printLog) {
				CyanLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- searchType: 0 (CATEGORY_NAME), category: '{}'",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
				                       categoryName);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendBestiarySearch(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t raceId = msg.getU16();

		if (printLog) {
			std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- raceId: {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), raceId,
			                       creatureName);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendCyclopediaBuyCharm(NetworkMessage& msg, bool printLog = true) {
	try {
		// Protocolo: action(u8) primeiro, depois charmId(u8) condicional, depois raceId(u16) condicional
		uint8_t action = msg.getU8();

		const char* actionName = "UNKNOWN";
		switch (action) {
		case 0:
			actionName = "UNLOCK_CHARM";
			break;
		case 1:
			actionName = "ASSIGN_TO_CREATURE";
			break;
		case 2:
			actionName = "UNASSIGN_FROM_CREATURE";
			break;
		case 3:
			actionName = "REMOVE_ALL_ASSIGNMENTS";
			break;
		}

		// charmId so e lido quando action != 3 (remove all)
		uint8_t charmId = 0;
		if (action != 3) {
			charmId = msg.getU8();
		}

		// raceId so e lido quando action == 1 (assign to creature)
		uint16_t raceId = 0;
		if (action == 1) {
			raceId = msg.getU16();
		}

		if (printLog) {
			std::string creatureName;
			if (raceId > 0) {
				creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);
			}
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- action: {} ({}) charmId: {} raceId: {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action,
			                       actionName, charmId, raceId, creatureName);
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendCyclopediaCharacterInfo(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t characterID = msg.getU32();
		uint8_t characterInfoType = msg.getU8();
		const auto infoType = static_cast<enums::CyclopediaCharacterInfoTypeEnums>(characterInfoType);

		std::string infoTypeName = "UNKNOWN";
		switch (infoType) {
		case enums::CYCLOPEDIA_INFO_BASE_INFORMATION:
			infoTypeName = "BASE_INFO";
			break;
		case enums::CYCLOPEDIA_INFO_GENERAL_STATS:
			infoTypeName = "GENERAL_STATS";
			break;
		case enums::CYCLOPEDIA_INFO_COMBAT_STATS:
			infoTypeName = "COMBAT_STATS";
			break;
		case enums::CYCLOPEDIA_INFO_RECENT_DEATHS:
			infoTypeName = "RECENT_DEATHS";
			break;
		case enums::CYCLOPEDIA_INFO_RECENT_PVP_KILLS:
			infoTypeName = "RECENT_PVP_KILLS";
			break;
		case enums::CYCLOPEDIA_INFO_ACHIEVEMENTS:
			infoTypeName = "ACHIEVEMENTS";
			break;
		case enums::CYCLOPEDIA_INFO_ITEM_SUMMARY:
			infoTypeName = "ITEM_SUMMARY";
			break;
		case enums::CYCLOPEDIA_INFO_OUTFITS_MOUNTS:
			infoTypeName = "OUTFITS_MOUNTS";
			break;
		case enums::CYCLOPEDIA_INFO_STORE_SUMMARY:
			infoTypeName = "STORE_SUMMARY";
			break;
		case enums::CYCLOPEDIA_INFO_INSPECTION:
			infoTypeName = "INSPECTION";
			break;
		case enums::CYCLOPEDIA_INFO_BADGES:
			infoTypeName = "BADGES";
			break;
		case enums::CYCLOPEDIA_INFO_TITLES:
			infoTypeName = "TITLES";
			break;
		}

		// Para mortes e kills PvP, informacoes de paginacao sao incluidas
		if (infoType == enums::CYCLOPEDIA_INFO_RECENT_DEATHS || infoType == enums::CYCLOPEDIA_INFO_RECENT_PVP_KILLS) {
			uint16_t entriesPerPage = msg.getU16();
			uint16_t page = msg.getU16();

			// Limita entriesPerPage entre 5 e 30
			if (entriesPerPage < 5)
				entriesPerPage = 5;
			if (entriesPerPage > 30)
				entriesPerPage = 30;

			// Garante que a pagina seja pelo menos 1
			if (page < 1)
				page = 1;

			if (printLog) {
				CyanLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- charId: {} type: {} ({}) entriesPerPage: {} page: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
				                       characterID, characterInfoType, infoTypeName, entriesPerPage, page);
			}

		} else {
			if (printLog) {
				CyanLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- charId: {}: type: {} ({})",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
				                       characterID, characterInfoType, infoTypeName);
			}
		}

		if (characterID == 0) {
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- characterID == 0");
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendCyclopediaHouseAction(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t houseActionType = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- houseActionType: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       houseActionType);
		}

		switch (houseActionType) {
		case 0: {  // playerCyclopediaHousesByTown
			const std::string townName = msg.getString();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- [playerCyclopediaHousesByTown] townName: '{}'", townName);
			}

			break;
		}
		case 1: {  // playerCyclopediaHouseBid
			const uint32_t houseId = msg.getU32();
			const uint64_t bidValue = msg.getU64();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- [playerCyclopediaHouseBid] houseId: {}, bidValue: {}", houseId, bidValue);
			}

			break;
		}
		case 2: {  // playerCyclopediaHouseMoveOut
			const uint32_t houseId = msg.getU32();
			const uint32_t timestamp = msg.getU32();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- [playerCyclopediaHouseMoveOut] houseId: {}, timestamp: {}", houseId, timestamp);
			}

			break;
		}
		case 3: {  // playerCyclopediaHouseTransfer
			const uint32_t houseId = msg.getU32();
			const uint32_t timestamp = msg.getU32();
			const std::string& newOwner = msg.getString();
			const uint64_t bidValue = msg.getU64();

			if (printLog) {
				CyanLog log;
				log.out << std::format(
				    "--- [playerCyclopediaHouseTransfer] houseId: {}, timestamp: {}, newOwner: '{}', bidValue: {}", houseId,
				    timestamp, newOwner, bidValue);
			}

			break;
		}
		case 4: {  // playerCyclopediaHouseCancelMoveOut
			const uint32_t houseId = msg.getU32();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- [playerCyclopediaHouseCancelMoveOut] houseId: {}", houseId);
			}

			break;
		}
		case 5: {  // playerCyclopediaHouseCancelTransfer
			const uint32_t houseId = msg.getU32();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- [playerCyclopediaHouseCancelTransfer] houseId: {}", houseId);
			}

			break;
		}
		case 6: {  // playerCyclopediaHouseAcceptTransfer
			const uint32_t houseId = msg.getU32();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- [playerCyclopediaHouseAcceptTransfer] houseId: {}", houseId);
			}

			break;
		}
		case 7: {  // playerCyclopediaHouseRejectTransfer
			const uint32_t houseId = msg.getU32();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- [playerCyclopediaHouseRejectTransfer] houseId: {}", houseId);
			}

			break;
		}
		default: {
			throw std::runtime_error(std::format("Unknown houseActionType: {} (0x{:02X}) - cannot determine packet length",
			                                     static_cast<unsigned>(houseActionType), houseActionType));
		}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendCyclopediaMapAction(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t action = msg.getU8();

		if (printLog) {
			const char* actionName = "UNKNOWN_ACTION";
			switch (action) {
			case 0:
				actionName = "MINI_MAP_MARKER";
				break;
			case 1:
				actionName = "DISCOVERY_DATA";
				break;
			case 2:
				actionName = "ACTIVE_RAID";
				break;
			case 3:
				actionName = "IMMINENT_RAID_MAIN_AREA";
				break;
			case 4:
				actionName = "IMMINENT_RAID_SUBAREA";
				break;
			case 5:
				actionName = "SET_DISCOVERY_AREA";
				break;
			case 6:
				actionName = "PASSAGE";
				break;
			case 7:
				actionName = "SUBAREA_MONSTERS";
				break;
			case 8:
				actionName = "MONSTER_BESTIARY";
				break;
			case 9:
				actionName = "DONATIONS";
				break;
			case 10:
				actionName = "SET_CURRENT_AREA";
				break;
			}

			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- action: {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), actionName,
			                       action);
		}

		// Consume remaining bytes (action-specific data, CipSoft-only structure)
		size_t rem = msg.remaining();
		if (rem > 0) {
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- {} remaining bytes (action-specific data)", rem);
			}
			msg.skipBytes(rem);
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendBosstiaryRequest(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		CyanLog log;
		log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

void clientSendBosstiarySlots(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		CyanLog log;
		log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

void clientSendHighscores(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t type = msg.getU8();
		const auto highscoreType = static_cast<enums::HighscoreType_t>(type);
		uint8_t category = msg.getU8();
		uint32_t vocation = msg.getU32();
		std::string worldName = msg.getString();
		uint8_t worldCategory = msg.getU8();
		uint8_t battleyeType = msg.getU8();

		const char* typeName = (highscoreType == enums::HIGHSCORE_GETENTRIES) ? "GET_ENTRIES" : "OUR_RANK";

		uint16_t page = 1;
		if (highscoreType == enums::HIGHSCORE_GETENTRIES) {
			page = msg.getU16();
			if (page < 1) {
				page = 1;
			}
		}

		uint8_t entriesPerPage = msg.getU8();
		// Limita entradas por pagina entre 5 e 30
		if (entriesPerPage < 5) {
			entriesPerPage = 5;
		}

		if (entriesPerPage > 30) {
			entriesPerPage = 30;
		}

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- type: {} ({}) category: {} vocation: {} world: '{}' worldCat: {}"
			                       "\n-- battleye: {} page: {} entriesPerPage: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), type,
			                       typeName, category, vocation, worldName, worldCategory, battleyeType, page,
			                       entriesPerPage);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendSetMonsterPodium(NetworkMessage& msg, bool printLog = true) {
	try {
		// Protocolo: u32 monsterRaceId, Position pos, u16 itemId (podio), u8 stackPos, u8 direction, u8 podiumVisible, u8 monsterVisible
		// Nota: CipSoft envia monsterRaceId como u32, mas o valor cabe em u16
		uint32_t monsterRaceIdRaw = msg.getU32();
		uint16_t monsterRaceId = static_cast<uint16_t>(monsterRaceIdRaw);
		Position pos = msg.getPosition();
		uint16_t itemId = msg.getU16();
		uint8_t stackPos = msg.getU8();
		uint8_t direction = msg.getU8();
		uint8_t podiumVisible = msg.getU8();
		uint8_t monsterVisible = msg.getU8();

		if (printLog) {
			const char* dirName = "UNKNOWN";
			switch (direction) {
			case 0:
				dirName = "NORTH";
				break;
			case 1:
				dirName = "EAST";
				break;
			case 2:
				dirName = "SOUTH";
				break;
			case 3:
				dirName = "WEST";
				break;
			}

			auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
			std::string itemNameDatabase = db.getItemName(itemId);

			CyanLog log;
			log.out << std::format(
			    "[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			    "\n--- monsterRaceId: {} (raw u32: {}) pos: ({},{},{}) item: {} (itemNameDatabase: '{}') stackPos: {}"
			    "\n--- direction: {} ({}) podiumVisible: {} monsterVisible: {}",
			    msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), monsterRaceId, monsterRaceIdRaw,
			    pos.x, pos.y, pos.z, itemId, itemNameDatabase, stackPos, direction, dirName, podiumVisible, monsterVisible);
		}

		// Valida direcao (deve ser 0-3 para direcoes cardeais)
		if (direction > 3) {
			if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
				YellowLog yellowLog;
				yellowLog.out << std::format("--- Invalid direction: {}", direction);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendPartyAnalyzerAction(NetworkMessage& msg, bool printLog = true) {
	try {
		// Estrutura sendPartyAnalyzerAction do OTClient:
		// U8 action
		// action 0: Sem dados adicionais (resetar/limpar)
		// action 1: U8 priceType (definir tipo de preco)
		// action 2: Sem dados adicionais (alternar)
		// action 3: U16 itemCount + [U16 itemId + U64 price] por item (definir precos customizados)
		uint8_t action = msg.getU8();

		const char* actionName = "UNKNOWN";
		switch (action) {
		case 0:
			actionName = "RESET";
			break;
		case 1:
			actionName = "SET_PRICE_TYPE";
			break;
		case 2:
			actionName = "TOGGLE";
			break;
		case 3:
			actionName = "SET_CUSTOM_PRICES";
			break;
		}

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- action {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action,
			                       actionName);
		}

		if (action == 1) {  // SET_PRICE_TYPE
			uint8_t priceType = msg.getU8();
			const char* priceTypeName = (priceType == 0) ? "NPC_PRICE" : (priceType == 1) ? "MARKET_PRICE" : "CUSTOM";
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- priceType {} ({})", priceType, priceTypeName);
			}

		} else if (action == 3) {  // SET_CUSTOM_PRICES
			uint16_t size = msg.getU16();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- itemCount {}", size);
			}

			auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

			for (auto i = 0; i < size; i++) {
				uint16_t itemId = msg.getU16();
				uint64_t price = msg.getU64();

				if (printLog) {
					std::string itemNameDatabase = db.getItemName(itemId);

					CyanLog log;
					log.out << std::format("- item[{}]: itemId {} (itemNameDatabase: '{}') price: {}", i + 1, itemId,
					                       itemNameDatabase, price);
				}
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendTeamFinderAssemble(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t action = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- action {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action);
		}

		if (action == 2) {  // Modificar status do membro
			uint32_t memberID = msg.getU32();
			uint8_t status = msg.getU8();
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- memberID {} status {}", memberID, status);
			}

		} else if (action == 3) {  // Criar nova entrada no buscador de equipe
			uint16_t minLevel = msg.getU16();
			uint16_t maxLevel = msg.getU16();
			uint8_t vocationIDs = msg.getU8();
			uint16_t teamSlots = msg.getU16();
			uint16_t freeSlots = msg.getU16();
			uint8_t partyBool = msg.getU8();
			uint32_t timestamp = msg.getU32();
			uint8_t teamType = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- minLevel: {}, maxLevel: {}, vocIDs: {}, teamSlots: {}, freeSlots: {}"
				                       "\n--- partyBool: {}, timestamp: {}, teamType: {}",
				                       minLevel, maxLevel, vocationIDs, teamSlots, freeSlots, partyBool, timestamp, teamType);
			}

			switch (teamType) {
			case 1: {
				uint16_t bossID = msg.getU16();
				if (printLog) {
					CyanLog log;
					log.out << std::format("--- Boss Hunt, bossID: {}", bossID);
				}
				break;
			}
			case 2: {
				uint16_t huntType = msg.getU16();
				uint16_t huntArea = msg.getU16();
				if (printLog) {
					CyanLog log;
					log.out << std::format("--- Hunt, huntType: {}, huntArea: {}", huntType, huntArea);
				}
				break;
			}
			case 3: {
				uint16_t questID = msg.getU16();
				if (printLog) {
					CyanLog log;
					log.out << std::format("--- Quest, questID: {}", questID);
				}
				break;
			}
			default:
				break;
			}
		}
		// Acoes 0 e 1 nao tem campos adicionais

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendTeamFinderJoin(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t action = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- action {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action);
		}

		if (action > 0) {  // Acoes 1 e 2 incluem leaderID
			uint32_t leaderID = msg.getU32();
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- leaderID {}", leaderID);
			}
		}

		// Acao 0 nao tem campos adicionais (exibir equipes disponiveis)

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendPacketUnknown(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint16_t unknownU16 = msg.getU16();  // 0

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {} [NAO CATALOGADO NO TFS E NO CANARY]"
			                       "\n--- unknownU16: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), unknownU16);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendExtendedOpcode(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t extOpcode = msg.getU8();
		std::string buffer = msg.getString();

		if (printLog) {
			const char* extOpcodeName = "UNKNOWN";
			switch (extOpcode) {
			case 0:
				extOpcodeName = "CYCLOPEDIA_COMMANDS";
				break;
			case 1:
				extOpcodeName = "OTC_PING";
				break;
			case 2:
				extOpcodeName = "OTC_PING (alias)";
				break;
			}

			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- extOpcode: {} ({}) bufferLen: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), extOpcode,
			                       extOpcodeName, buffer.length());

			// Loga conteudo do buffer se for pequeno o suficiente
			if (!buffer.empty() && buffer.length() <= 100) {
				log.out << std::format("\n--- buffer: '{}'", buffer);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendPlayerTyping(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t isTyping = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- isTyping: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), isTyping);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendChannelInvite(NetworkMessage& msg, bool printLog = true) {
	try {
		std::string playerName = msg.getString();
		uint16_t channelId = msg.getU16();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- playerName: '{}' channelId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), playerName,
			                       channelId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendChannelExclude(NetworkMessage& msg, bool printLog = true) {
	try {
		std::string playerName = msg.getString();
		uint16_t channelId = msg.getU16();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- playerName: '{}' channelId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), playerName,
			                       channelId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendOpenOwnChannel(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		CyanLog log;
		log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

void clientSendGuildMessage(NetworkMessage& msg, bool printLog = true) {
	try {
		std::string message = msg.getString();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- message: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), message);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendEditGuildMessage(NetworkMessage& msg, bool printLog = true) {
	try {
		std::string message = msg.getString();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- message: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), message);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendForgeEnter(NetworkMessage& msg, bool printLog = true) {
	try {
		// 0 = fusao, 1 = transferencia, 2 = po para lasca, 3 = lasca para nucleo, 4 = aumentar limite de po
		uint8_t actionType = msg.getU8();

		if (printLog) {
			const char* actionName = "Unknown";
			switch (actionType) {
			case 0:
				actionName = "Fusion";
				break;
			case 1:
				actionName = "Transfer";
				break;
			case 2:
				actionName = "DustToSliver";
				break;
			case 3:
				actionName = "SliverToCore";
				break;
			case 4:
				actionName = "IncreaseDustLimit";
				break;
			}
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- actionType: {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), actionType,
			                       actionName);
		}

		if (actionType == 0 || actionType == 1) {  // Fusao ou Transferencia
			uint8_t convergence = msg.getU8();
			uint16_t firstItemId = msg.getU16();
			uint8_t tier = msg.getU8();
			uint16_t secondItemId = msg.getU16();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- convergence: {}, firstItemId: {}, tier: {}, secondItemId: {}", convergence,
				                       firstItemId, tier, secondItemId);
			}

			if (actionType == 0 && !convergence) {  // Apenas fusao (sem convergencia)
				uint8_t usedCore = msg.getU8();
				uint8_t reduceTierLoss = msg.getU8();

				if (printLog) {
					CyanLog log;
					log.out << std::format("--- usedCore: {}, reduceTierLoss: {}", usedCore, reduceTierLoss);
				}
			}
		}
		// Acoes 2, 3, 4 nao tem campos adicionais

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendForgeBrowseHistory(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t page = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- page: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), page);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendOperationSystemInfo(NetworkMessage& msg, bool printLog = true) {
	try {
		const std::string operationSystemInfo = msg.getString();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {} [NAO CATALOGADO NO TFS E NO CANARY]"
			                       "\n--- operationSystemInfo: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       operationSystemInfo);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendClaimTournamentReward(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		CyanLog log;
		log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

void clientSendTournamentInformation(NetworkMessage& msg, bool printLog = true) {
	try {
		// Tournament feature (removed from game, not in Canary)
		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- Tournament information request (legacy feature)",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

		size_t rem = msg.remaining();
		if (rem > 0) {
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- {} remaining bytes (tournament data)", rem);
			}
			msg.skipBytes(rem);
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendSubscribeToUpdates(NetworkMessage& msg, bool printLog = true) {
	try {
		// Tournament update subscription (removed from game, not in Canary)
		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- Subscribe to updates request (legacy feature)",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

		size_t rem = msg.remaining();
		if (rem > 0) {
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- {} remaining bytes (subscription data)", rem);
			}
			msg.skipBytes(rem);
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendTournamentLeaderboard(NetworkMessage& msg, bool printLog = true) {
	try {
		// Ref: source-beto protocolgame.cpp:1715 parseTournamentLeaderboard
		uint8_t leaderboardType = msg.getU8();

		if (leaderboardType == 0) {
			// World leaderboard
			std::string worldName = msg.getString();
			uint16_t currentPage = msg.getU16();

			if (printLog) {
				CyanLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- leaderboardType: WORLD (0) worldName: '{}' currentPage: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), worldName,
				                       currentPage);
			}
		} else if (leaderboardType == 1) {
			// Character leaderboard
			std::string worldName = msg.getString();
			std::string characterName = msg.getString();

			if (printLog) {
				CyanLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- leaderboardType: CHARACTER (1) worldName: '{}' characterName: '{}'",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), worldName,
				                       characterName);
			}
		} else {
			if (printLog) {
				CyanLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- leaderboardType: UNKNOWN ({})",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
				                       leaderboardType);
			}
		}

		uint8_t elementsPerPage = msg.getU8();
		if (printLog) {
			CyanLog log;
			log.out << std::format("--- elementsPerPage: {}", elementsPerPage);
		}

		size_t rem = msg.remaining();
		if (rem > 0) {
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- {} remaining bytes", rem);
			}
			msg.skipBytes(rem);
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendOpenRewardWall(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		CyanLog log;
		log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

void clientSendDailyRewardHistory(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		CyanLog log;
		log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

void clientSendCollectDailyReward(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t bonusShrine = msg.getU8();
		uint8_t itemCount = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- bonusShrine {} itemCount {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), bonusShrine,
			                       itemCount);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		for (auto i = 0; i < itemCount; i++) {
			uint16_t itemId = msg.getU16();
			uint8_t count = msg.getU8();

			if (printLog) {
				std::string itemNameDatabase = db.getItemName(itemId);

				CyanLog log;
				log.out << std::format("--- item[{}]: itemId {} (itemNameDatabase: '{}') count {}", i + 1, itemId,
				                       itemNameDatabase, count);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendCollectAllReward(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		CyanLog log;
		log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

void clientSendInspectObject(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t inspectionType = msg.getU8();

		const auto opt = magic_enum::enum_cast<InspectionType_t>(inspectionType);
		const std::string_view inspectionName = opt ? magic_enum::enum_name(*opt) : "INSPECT_UNKNOWN";

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- inspectionType: {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       inspectionName, inspectionType);
		}

		if (inspectionType == enums::INSPECT_NORMALOBJECT) {
			Position pos = msg.getPosition();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- pos ({},{},{})", pos.x, pos.y, pos.z);
			}

		} else if (inspectionType == enums::INSPECT_NPCTRADE || inspectionType == enums::INSPECT_CYCLOPEDIA ||
		           inspectionType == enums::INSPECT_PROFICIENCY) {
			uint16_t itemId = msg.getU16();
			uint8_t itemCount = msg.getU8();

			if (printLog) {
				auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
				std::string itemNameDatabase = db.getItemName(itemId);

				CyanLog log;
				log.out << std::format("--- itemId: {} (ItemNameDatabase: {}) count: {}", itemId, itemNameDatabase, itemCount);
			}
		} else {
			throw std::runtime_error(std::format("Unknown inspectionType: {} (0x{:02X}) - cannot determine packet length",
			                                     static_cast<unsigned>(inspectionType), inspectionType));
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendInspectPlayer(NetworkMessage& msg, bool printLog = true) {
	try {
		// Ref: tfs-paulistinha protocolgame.cpp:6713 parseInspectionPlayer
		// InspectionParseFlag_t: NONE=0, INVITE=1, ASK=2, ALLOW=3, INSPECT=4, REVOKE=5, ALLOW_ALL_INSPECT=6, DISMISS_ALL_INSPECT=7
		// Nota: tipos 6 (ALLOW_ALL_INSPECT) e 7 (DISMISS_ALL_INSPECT) sao acoes globais
		// e o cliente NAO envia targetId para eles (payload = apenas 1 byte de type).
		// O TFS le targetId incondicionalmente, mas funciona porque nao faz bounds checking rigido.
		uint8_t type = msg.getU8();
		uint32_t targetId = 0;
		if (type != 6 && type != 7 && msg.remaining() >= 4) {
			targetId = msg.getU32();
		}

		if (printLog) {
			const char* typeName = "UNKNOWN";
			switch (type) {
			case 0:
				typeName = "NONE";
				break;
			case 1:
				typeName = "INVITE";
				break;
			case 2:
				typeName = "ASK";
				break;
			case 3:
				typeName = "ALLOW";
				break;
			case 4:
				typeName = "INSPECT";
				break;
			case 5:
				typeName = "REVOKE";
				break;
			case 6:
				typeName = "ALLOW_ALL_INSPECT";
				break;
			case 7:
				typeName = "DISMISS_ALL_INSPECT";
				break;
			}

			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- type: {} ({}) targetId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), typeName,
			                       type, targetId);
		}

		// Consume any remaining bytes
		size_t rem = msg.remaining();
		if (rem > 0) {
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- {} remaining bytes", rem);
			}
			msg.skipBytes(rem);
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendGetObjectInfo(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t size = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- size: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), size);
		}

		for (auto i = 0; i < size; ++i) {
			const uint16_t objectId = msg.getU16();
			const uint8_t data = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("--- [{}] objectId {}, data {}", i + 1, objectId, data);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendGetTransactionDetails(NetworkMessage& msg, bool printLog = true) {
	try {
		// Canary protocolgame.cpp:1381 -> case 0xC9: /* update tile */ break; (no-op, reads nothing)
		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
			                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

		size_t rem = msg.remaining();
		if (rem > 0) {
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- {} remaining bytes (unknown structure)", rem);
			}
			msg.skipBytes(rem);
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendBugReport(NetworkMessage& msg, bool printLog = true) {
	try {
		// Estrutura sendBugReport do OTClient para v14.05+ (feature GameDynamicBugReporter a partir de v1320+):
		// U8 category + String comment
		// Nota: Versoes mais antigas sem GameDynamicBugReporter tinham apenas String comment
		uint8_t category = msg.getU8();
		std::string comment = msg.getString();

		if (printLog) {
			const char* categoryName = "UNKNOWN";
			switch (category) {
			case 0:
				categoryName = "MAP";
				break;
			case 1:
				categoryName = "TYPO";
				break;
			case 2:
				categoryName = "TECHNICAL";
				break;
			case 3:
				categoryName = "OTHER";
				break;
			}

			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- category: {} ({}) comment: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), category,
			                       categoryName, comment);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// CLIENT_WHEEL_GEM_ACTION // 0xE7 // 231
// Canary winter-update 2025: parseWheelGemAction
//   u8 action  -> WheelGemAction_t { Destroy=0, Reveal=1, SwitchDomain=2, ToggleLock=3, ImproveGrade=4 }
//   u8 param   -> destroy/switch/lock: gemId; reveal: WheelGemQuality_t (Lesser/Regular/Greater); improveGrade: WheelFragmentType_t (Greater/Lesser)
//   [if action == ImproveGrade] u8 pos
//
// Layout TFS paulistinha (data/lib/core/wheelofdestiny/protocol.lua) tem variantes condicionais
// para destroy/switch/lock baseadas em version >= 1340 (u16 ao inves de u8). Em protocolo Canary
// moderno (>= 1410) o param e sempre u8 — adotamos a versao moderna.
//
// Substitui o antigo CLIENT_THANK_YOU (label incorreto, nao existia esse opcode em Canary moderno).
void clientSendWheelGemAction(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t action = msg.getU8();
		const uint8_t param = msg.getU8();

		const char* actionName = "?";
		switch (action) {
		case 0:
			actionName = "Destroy";
			break;
		case 1:
			actionName = "Reveal";
			break;
		case 2:
			actionName = "SwitchDomain";
			break;
		case 3:
			actionName = "ToggleLock";
			break;
		case 4:
			actionName = "ImproveGrade";
			break;
		default:
			break;
		}

		uint8_t pos = 0;
		bool hasPos = false;
		if (action == 4) {  // ImproveGrade le um terceiro byte
			pos = msg.getU8();
			hasPos = true;
		}

		if (printLog) {
			CyanLog log;
			if (hasPos) {
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- action: {} ({}) param: {} pos: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action,
				                       actionName, param, pos);
			} else {
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- action: {} ({}) param: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action,
				                       actionName, param);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendRuleViolationReport(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t reason = msg.getU8();
		std::string targetName = msg.getString();
		std::string comment = msg.getString();
		std::string translation = msg.getString();

		uint16_t statementId = 0;
		if (msg.canRead(2)) {
			statementId = msg.getU16();
		}

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- reason: {} targetName: '{}' statementId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), reason,
			                       targetName, statementId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendStoreEvent(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t eventType = msg.getU8();
		uint32_t offerId = msg.getU32();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- eventType: {} offerId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), eventType,
			                       offerId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendFeatureEvent(NetworkMessage& msg, bool printLog = true) {
	try {
		// Opcode reused across versions:
		// - source-beto: parseRequestCharmData() - no payload (just requests charm data)
		// - CipSoft newer: CLIENT_FEATURE_EVENT with U8 eventType + event-specific data
		if (msg.remaining() == 0) {
			// No payload variant (charm data request)
			if (printLog) {
				CyanLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- Request charm data (no payload)",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
			}
		} else {
			// Feature event variant with eventType
			uint8_t eventType = msg.getU8();

			if (printLog) {
				CyanLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- eventType: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), eventType);
			}

			size_t rem = msg.remaining();
			if (rem > 0) {
				if (printLog) {
					CyanLog log;
					log.out << std::format("--- {} remaining bytes (event-specific data)", rem);
				}
				msg.skipBytes(rem);
			}
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendGreet(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t npcId = msg.getU32();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- npcId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), npcId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendSetHirelingName(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t hirelingId = msg.getU32();
		std::string name = msg.getString();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- hirelingId: {} name: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), hirelingId,
			                       name);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendResourceBalance(NetworkMessage& msg, bool printLog = true) {
	try {
		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
			                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		if (protocolVersion >= 1512) {
			uint8_t resourceTypeByte = msg.getU8();

			if (printLog) {
				const auto opt = magic_enum::enum_cast<ResourceTypes>(resourceTypeByte);
				const std::string_view resourceName = opt ? magic_enum::enum_name(*opt) : "RESOURCE_UNKNOWN";

				CyanLog log;
				log.out << std::format("--- resourceType: {} ({})", resourceName, resourceTypeByte);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendBlessingsDialog(NetworkMessage& msg, bool printLog = true) {
	try {
		// Pacote sem payload - apenas dispara envio da janela de blessings pelo servidor
		// Ref: Canary protocolgame.cpp:1395 -> sendBlessingWindow() (sem parametros)
		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- Requesting blessings dialog (no payload)",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// CLIENT_TRACK_QUEST // 0xD0 // 208 // REVISION 1511
void clientSendTrackQuest(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t questMissions = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- questMissions: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       questMissions);
		}

		for (auto i = 0; i < questMissions; ++i) {
			uint16_t mission = msg.getU16();

			if (printLog) {
				CyanLog log;
				log.out << std::format("- [{}] mission {}", i + 1, mission);
			}
		}

		const uint8_t automaticallyTrackNewQuests = msg.getU8();
		const uint8_t automaticallyUntrackCompletedQuests = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("--- automaticallyTrackNewQuests: {}, automaticallyUntrackCompletedQuests: {}",
			                       automaticallyTrackNewQuests, automaticallyUntrackCompletedQuests);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendMarketStatistics(NetworkMessage& msg, bool printLog = true) {
	try {
		// CIPSOFT 15.x: pacote pode chegar sem payload (abertura da cyclopedia/Items)
		// ou com itemId u16 (consulta de item especifico no market)
		if (!msg.canRead(2)) {
			if (printLog) {
				CyanLog log;
				log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {} (no payload — open market stats overview)",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
			}
			return;
		}

		uint16_t itemId = msg.getU16();

		if (printLog) {
			auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
			std::string itemNameDatabase = db.getItemName(itemId);

			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- itemId {} (itemNameDatabase: '{}')",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemId,
			                       itemNameDatabase);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendJoinAggression(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t creatureId = msg.getU32();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendMarkGameNewsAsRead(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		CyanLog log;
		log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

void clientSendCharacterTradeConfigAction(NetworkMessage& msg, bool printLog = true) {
	try {
		// CipSoft character bazaar/trading action (not in Canary)
		uint8_t action = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- action: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action);
		}

		size_t rem = msg.remaining();
		if (rem > 0) {
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- {} remaining bytes (action-specific data)", rem);
			}
			msg.skipBytes(rem);
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendPurchaseSorting(NetworkMessage& msg, bool printLog = true) {
	try {
		// Ref: tfs-paulistinha protocolgame.cpp:1688 parseSortPurchase
		// Reads 1 byte: boolean flag for sorting enabled/disabled
		uint8_t enabled = msg.getU8();

		if (printLog) {
			CyanLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- sortingEnabled: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       enabled ? "true" : "false");
		}

		size_t rem = msg.remaining();
		if (rem > 0) {
			if (printLog) {
				CyanLog log;
				log.out << std::format("--- {} remaining bytes", rem);
			}
			msg.skipBytes(rem);
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void clientSendDisbandParty(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		CyanLog log;
		log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

}  // namespace

////////////////////////////////////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////////////////////////////////////

namespace ttrace::protocol::parsers {

void readClientPacket(uint16_t protocolVersion, std::span<const uint8_t> payload, size_t currentPacketOffset = 0,
                      std::span<const uint8_t> fullMessage = {},
                      ttrace::protocol::codec::SessionState* session = nullptr) {
	NetworkMessage msg(protocolVersion, payload, currentPacketOffset, fullMessage);

	const uint8_t opcode = msg.getU8();
	msg.setOpcode(opcode);
	msg.setOpcodeName(magic_enum::enum_name(static_cast<ClientOpcode>(opcode)));
	ttrace::protocol::TrafficStats::instance().recordPacket(ttrace::protocol::PacketDirection::Client);

	// Verifica se o log esta habilitado para este opcode
	bool printLog = ttrace::protocol::enums::isClientOpcodeLoggingEnabled(opcode);

	bool printRemaning = true;

	// Inicia captura da saida de log do parser para o dashboard web
	ttrace::web::startCapture();

	switch (opcode) {
	case static_cast<uint8_t>(ClientOpcode::CLIENT_PENDING_GAME):
		clientSendPendingGame(msg, printLog, session);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_SECONDARY_LOGIN):
		clientSendSecondaryLogin(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_ENTER_GAME):
		clientSendEnterGame(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_PURCHASE_SORTING):
		clientSendPurchaseSorting(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_QUIT_GAME):
		clientSendQuitGame(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CONNECTION_PING_BACK):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_PING):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_PING_BACK):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_PERFORMANCE_METRICS):
		clientSendPerformanceMetrics(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_STASH_ACTION):
		clientSendStashWithdraw(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_DEPOT_SEARCH_RETRIEVE):
		clientSendRetrieveDepotSearch(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CYCLOPEDIA_MONSTER_TRACKER):
		clientSendCyclopediaMonsterTracker(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_PARTY_ANALYZER_ACTION):
		clientSendPartyAnalyzerAction(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_TEAM_FINDER_ASSEMBLE):
		clientSendTeamFinderAssemble(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_TEAM_FINDER_JOIN):
		clientSendTeamFinderJoin(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_PACKET_UNKNOWN):
		clientSendPacketUnknown(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_EXTENDED_OPCODE):
		clientSendExtendedOpcode(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_PLAYER_TYPING):
		clientSendPlayerTyping(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CLIENT_VERIFICATION):
		clientSendClientVerification(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_TASK_BOARD):
		clientSendTaskBoard(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_IMBUEMENT_DURATIONS):
		clientSendImbuementDurations(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_OPEN_WHEEL):
		clientSendOpenWheel(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_SAVE_WHEEL):
		clientSendSaveWheel(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CHECK_CLIENT):
		clientSendCheckClient(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_AUTO_WALK):
		clientSendAutoWalk(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_STOP):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MOVE_NORTH):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MOVE_EAST):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MOVE_SOUTH):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MOVE_WEST):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MOVE_NORTH_EAST):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MOVE_SOUTH_EAST):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MOVE_NORTH_WEST):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_TUTORIAL_CHANGE_VOCATION):
		clientSendTutorialChangeVocation(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MOVE_SOUTH_WEST):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_TURN_NORTH):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_TURN_EAST):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_TURN_SOUTH):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_TURN_WEST):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_TELEPORT):
		clientSendTeleport(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_START_OFFLINE_TRAINING):
		clientSendStartOfflineTraining(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CONTAINER_FILTERS):
		clientSendContainerFilters(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CHARACTER_TRADE_CONFIG_ACTION):
		clientSendCharacterTradeConfigAction(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_EQUIP_ITEM):
		clientSendEquipItem(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MOVE_ITEM):
		clientSendMoveItem(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_USE_ITEM):
		clientSendUseItem(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_USE_ITEM_WITH):
		clientSendUseItemWith(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_USE_ON_CREATURE):
		clientSendUseOnCreature(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_ROTATE_ITEM):
		clientSendRotateItem(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CONFIGURE_SHOWOFF_SOCKET):
		clientSendConfigureShowoffSocket(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_TOGGLE_WRAP_STATE):
		clientSendToggleWrapState(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_LOOK):
		clientSendLook(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_LOOK_CREATURE):
		clientSendLookCreature(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_JOIN_AGGRESSION):
		clientSendJoinAggression(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CLOSE_CONTAINER):
		clientSendCloseContainer(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_UP_CONTAINER):
		clientSendUpContainer(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_EDIT_TEXT):
		clientSendTextWindow(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_EDIT_LIST):
		clientSendHouseWindow(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_BROWSE_FIELD):
		clientSendBrowseField(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_SEEK_IN_CONTAINER):
		clientSendSeekInContainer(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_OPEN_PARENT_CONTAINER):
		clientSendOpenParentContainer(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_QUICK_LOOT):
		clientSendQuickLoot(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_LOOT_CONTAINER):
		clientSendLootContainer(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_QUICK_LOOT_BLACK_WHITELIST):
		clientSendQuickLootBlackWhitelist(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_OPEN_DEPOT_SEARCH):
		clientSendOpenDepotSearch(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CLOSE_DEPOT_SEARCH):
		clientSendCloseDepotSearch(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_DEPOT_SEARCH_TYPE):
		clientSendDepotSearchType(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_INSPECT_NPC_TRADE):
		clientSendInspectNpcTrade(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_BUY_ITEM):
		clientSendBuyItem(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_SELL_ITEM):
		clientSendSellItem(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CLOSE_NPC_TRADE):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_REQUEST_TRADE):
		clientSendRequestTrade(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_INSPECT_TRADE):
		clientSendInspectTrade(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_ACCEPT_TRADE):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_REJECT_TRADE):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_TALK):
		clientSendTalk(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_REQUEST_CHANNELS):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_JOIN_CHANNEL):
		clientSendJoinChannel(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_LEAVE_CHANNEL):
		clientSendLeaveChannel(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_PRIVATE_CHANNEL):
		clientSendPrivateChannel(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CLOSE_NPC_CHANNEL):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_GUILD_MESSAGE):
		clientSendGuildMessage(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_EDIT_GUILD_MESSAGE):
		clientSendEditGuildMessage(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_SET_MONSTER_PODIUM):
		clientSendSetMonsterPodium(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_SET_TACTICS):
		clientSendSetTactics(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_ATTACK):
		clientSendAttack(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_FOLLOW):
		clientSendFollow(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_SOUL_SEALS_FIGHT):
		clientSendSoulSealsFight(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CANCEL_ATTACK_AND_FOLLOW):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_FORGE_ENTER):
		clientSendForgeEnter(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_FORGE_BROWSE_HISTORY):
		clientSendForgeBrowseHistory(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_OPERATION_SYSTEM_INFO):
		clientSendOperationSystemInfo(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CLAIM_TOURNAMENT_REWARD):
		clientSendClaimTournamentReward(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_TOURNAMENT_INFORMATION):
		clientSendTournamentInformation(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_SUBSCRIBE_TO_UPDATES):
		clientSendSubscribeToUpdates(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_TOURNAMENT_LEADERBOARD):
		clientSendTournamentLeaderboard(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_SELECT_SPELL_AIM):
		clientSendSelectSpellAim(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_GET_TRANSACTION_DETAILS):
		clientSendGetTransactionDetails(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_UPDATE_EXIVA_OPTIONS):
		clientSendUpdateExivaOptions(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_INSPECT_OBJECT):
		clientSendInspectObject(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_INSPECT_PLAYER):
		clientSendInspectPlayer(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_BLESSINGS_DIALOG):
		clientSendBlessingsDialog(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_TRACK_QUEST):
		clientSendTrackQuest(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MARKET_STATISTICS):
		clientSendMarketStatistics(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_INVITE_TO_PARTY):
		clientSendPartyU32Only(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_JOIN_PARTY):
		clientSendPartyU32Only(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_REVOKE_INVITATION):
		clientSendPartyU32Only(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_PASS_LEADERSHIP):
		clientSendPartyU32Only(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_LEAVE_PARTY):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_SHARE_EXPERIENCE):
		clientSendShareExperience(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_DISBAND_PARTY):
		clientSendDisbandParty(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_OPEN_OWN_CHANNEL):
		clientSendOpenOwnChannel(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_INVITE_TO_CHANNEL):
		clientSendChannelInvite(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_EXCLUDE_FROM_CHANNEL):
		clientSendChannelExclude(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CYCLOPEDIA_HOUSE_ACTION):
		clientSendCyclopediaHouseAction(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_BOSSTIARY_REQUEST):
		clientSendBosstiaryRequest(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_BOSSTIARY_SLOTS):
		clientSendBosstiarySlots(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_VIP_ADD):
		clientSendVipAdd(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_VIP_REMOVE):
		clientSendVipRemove(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_VIP_EDIT):
		clientSendVipEdit(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_VIP_GROUP_ACTION):
		clientSendVipGroupAction(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MARK_GAME_NEWS_AS_READ):
		clientSendMarkGameNewsAsRead(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_BESTIARY_RACES):
		clientSendBestiaryRaces(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_BESTIARY_OVERVIEW):
		clientSendBestiaryOverview(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_BESTIARY_SEARCH):
		clientSendBestiarySearch(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CYCLOPEDIA_BUY_CHARM):
		clientSendCyclopediaBuyCharm(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CYCLOPEDIA_CHARACTER_INFO):
		clientSendCyclopediaCharacterInfo(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_BUG_REPORT):
		clientSendBugReport(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_WHEEL_GEM_ACTION):
		clientSendWheelGemAction(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_STORE_EVENT):
		clientSendStoreEvent(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_FEATURE_EVENT):
		clientSendFeatureEvent(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_SET_HIRELING_NAME):
		clientSendSetHirelingName(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_RESOURCE_BALANCE):
		clientSendResourceBalance(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_GREET):
		clientSendGreet(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_REQUEST_OUTFIT):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_SET_OUTFIT):
		clientSendSetOutfit(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MOUNT):
		clientSendMount(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_APPLY_IMBUEMENT):
		clientSendApplyImbuement(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CLEAR_IMBUEMENT):
		clientSendClearImbuement(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_OPEN_REWARD_WALL):
		clientSendOpenRewardWall(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_DAILY_REWARD_HISTORY):
		clientSendDailyRewardHistory(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_COLLECT_DAILY_REWARD):
		clientSendCollectDailyReward(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_CYCLOPEDIA_MAP_ACTION):
		clientSendCyclopediaMapAction(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_GET_QUEST_LOG):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_GET_QUEST_LINE):
		clientSendGetQuestLine(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_RULE_VIOLATION_REPORT):
		clientSendRuleViolationReport(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_GET_OBJECT_INFO):
		clientSendGetObjectInfo(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_IMBUEMENT_WINDOW):
		clientSendImbuementWindow(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_WEAPON_PROFICIENCY):
		clientSendWeaponProficiency(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_BOSSTIARY_SLOT_ACTION):
		clientSendBosstiarySlotAction(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_HIGHSCORES):
		clientSendHighscores(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_OPEN_STORE):
		clientSendOpenStore(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_REQUEST_STORE_OFFERS):
		clientSendRequestStoreOffers(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_BUY_STORE_OFFER):
		clientSendBuyStoreOffer(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_OPEN_TRANSACTION_HISTORY):
		clientSendOpenTransactionHistory(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_GET_TRANSACTION_HISTORY):
		clientSendGetTransactionHistory(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_TRANSFER_CURRENCY):
		clientSendTransferCurrency(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_PREY_ACTION):
		clientSendPreyAction(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_PREY_REQUEST):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_GET_OFFER_DESCRIPTION):
		clientSendGetOfferDescription(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MARKET_LEAVE):
		clientSendMarketLeave(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MARKET_BROWSE):
		clientSendMarketBrowse(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MARKET_CREATE):
		clientSendMarketCreate(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MARKET_CANCEL):
		clientSendMarketCancel(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_MARKET_ACCEPT):
		clientSendMarketAccept(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_ANSWER_MODAL_DIALOG):
		clientSendAnswerModalDialog(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_COLLECT_ALL_REWARD):
		clientSendCollectAllReward(msg, printLog);
		break;

	case static_cast<uint8_t>(ClientOpcode::CLIENT_FRIEND_SYSTEM_ACTION):
		clientSendFriendSystemAction(msg, printLog);
		break;

	default: {
		// Opcode desconhecido: o pacote inteiro (opcode incluso) vira uma entrada "unknown"
		// em hex para o dashboard, sem adivinhar o formato.
		const size_t remainingBytes = payload.size();
		ttrace::protocol::UnknownOpcodeStats::instance().record(ttrace::protocol::PacketDirection::Client, opcode,
		                                                        remainingBytes);

		if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
			YellowLog log;
			log.out << std::format("[CLIENT] Unknown opcode: 0x{:02X} ({}) - {} bytes exibidos em hex, sem interpretacao",
			                       opcode, static_cast<unsigned>(opcode), remainingBytes);
		}

		ttrace::web::stopCapture();
		if (ttrace::web::g_packetNotifier) {
			ttrace::web::g_packetNotifier(
			    "client", opcode, ttrace::protocol::unknownOpcodeName(opcode), remainingBytes, payload.data(), payload.size(),
			    std::format("[CLIENT] Unknown\nOpcode desconhecido 0x{:02X} ({})\n{} bytes, sem interpretacao", opcode,
			                static_cast<unsigned>(opcode), remainingBytes));
		}
		return;
	}
	}

	// Para a captura e notifica o dashboard web (apenas para opcodes com log habilitado em ClientOpcodeConfig)
	std::string summary = ttrace::web::stopCapture();
	if (ttrace::web::g_packetNotifier && ttrace::protocol::enums::isClientOpcodeLoggingEnabled(opcode)) {
		ttrace::web::g_packetNotifier("client", opcode, std::string(msg.getOpcodeName()), msg.getBufferPosition(),
		                              payload.data(), payload.size(), summary);
	}

	// Verifica bytes nao lidos apos o parsing
	if (printRemaning && msg.remaining() > 0) {
		if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
			RedLog log;
			log.out << std::format("[CLIENT] Opcode: 0x{:02X} ({}) - {} - WARNING: {} unread bytes remaining",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       msg.remaining());

			ttrace::utils::common::analyzePacketBytes(
			    "warn",
			    std::format("[CLIENT][{}] PARSE ERROR (failed at pos {})", msg.getOpcodeName(), msg.getBufferPosition())
			        .c_str(),
			    msg.getBufferData(),
			    0,                       // Inicio do pacote
			    msg.getBufferPosition()  // Posicao do erro
			);
		}
	}
}

}  // namespace ttrace::protocol::parsers
