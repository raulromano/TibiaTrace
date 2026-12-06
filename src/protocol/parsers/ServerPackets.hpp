#pragma once

#include <algorithm>
#include <array>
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
#include "protocol/OtcrExtras.hpp"
#include "protocol/TrafficStats.hpp"
#include "protocol/UnknownOpcodeStats.hpp"
#include "protocol/enums/OTClientFeatures.hpp"
#include "protocol/enums/ProtocolDefinitions.hpp"
#include "protocol/enums/ServerOpcodeConfig.hpp"
#include "protocol/enums/ServerOpcodes.hpp"
#include "protocol/items/ItemDatabase.hpp"
#include "protocol/parsers/NetworkMessage.hpp"
#include "protocol/parsers/ServerPacketParser.hpp"
#include "utils/Common.hpp"
#include "utils/Constants.hpp"

// Nota: o range do magic_enum (0-255) e configurado em pch.hpp antes de incluir magic_enum.hpp
// Isso permite que o magic_enum reconheca todos os opcodes do Tibia (0x00 - 0xFF)
#include <magic_enum.hpp>

#include "web/PacketNotifier.hpp"
#include "web/TrackerData.hpp"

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
static constexpr std::string_view GREEN = "\x1b[32m";
static constexpr std::string_view RED = "\x1b[31m";
static constexpr std::string_view YELLOW = "\x1b[33m";
static constexpr std::string_view RESET = "\x1b[0m";
static constexpr std::string_view GRAY = "\x1b[90m";
inline constexpr std::string_view MAGENTA = "\x1b[35m";

// Auxiliares de log colorido baseados em RAII (com TeeOStream para captura do dashboard web)
struct GreenLog {
	std::osyncstream m_syncOut;
	ttrace::web::TeeOStream out;

	explicit GreenLog(std::ostream& os = std::cout) : m_syncOut(os), out{m_syncOut} { m_syncOut << GREEN; }

	~GreenLog() {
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

struct GreyLog {
	std::osyncstream m_syncOut;
	ttrace::web::TeeOStream out;

	explicit GreyLog(std::ostream& os = std::cout) : m_syncOut(os), out{m_syncOut} { m_syncOut << GRAY; }

	~GreyLog() {
		m_syncOut << RESET << '\n';
		if (ttrace::web::g_capturingSummary) {
			ttrace::web::g_summaryCapture << '\n';
		}
	}
};

struct MagentaLog {
	std::osyncstream m_syncOut;
	ttrace::web::TeeOStream out;

	explicit MagentaLog(std::ostream& os = std::cout) : m_syncOut(os), out{m_syncOut} { m_syncOut << MAGENTA; }

	~MagentaLog() {
		m_syncOut << RESET << '\n';
		if (ttrace::web::g_capturingSummary) {
			ttrace::web::g_summaryCapture << '\n';
		}
	}
};

}  // namespace

// ============================================================================

using ttrace::protocol::Position;
using ttrace::protocol::enums::BannerSkillsEnums;
using ttrace::protocol::enums::BannerTypes;
using ttrace::protocol::enums::CombatEnums;
using ttrace::protocol::enums::CreatureInstanceType;
using ttrace::protocol::enums::CreatureTypeEnums;
using ttrace::protocol::enums::CyclopediaCharacterInfoTypeEnums;
using ttrace::protocol::enums::CyclopediaMapDataTypes;
using ttrace::protocol::enums::CyclopediaSkillsEnums;
using ttrace::protocol::enums::ImpactAnalyzerType;
using ttrace::protocol::enums::ResourceTypes;
using ttrace::protocol::enums::ScreenshotAndBannerTypes;
using ttrace::protocol::enums::ServerOpcode;
using ttrace::protocol::enums::SkillsEnums;
using ttrace::protocol::enums::TaskBoardEnums;
using ttrace::protocol::items::ItemType;
using ttrace::protocol::parsers::NetworkMessage;

namespace {

////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// HELPERS
////////////////////////////////////////////////////////////////////////////////////////////////////////////////

static std::string hexPreview(const std::vector<uint8_t>& v, size_t maxBytes = 16) {
	static const char* k = "0123456789ABCDEF";
	const size_t n = std::min(maxBytes, v.size());
	std::string s;
	s.reserve(n * 3);
	for (size_t i = 0; i < n; ++i) {
		unsigned b = v[i];
		s.push_back(k[(b >> 4) & 0xF]);
		s.push_back(k[b & 0xF]);
		if (i + 1 < n)
			s.push_back(' ');
	}
	if (v.size() > n)
		s += " ...";
	return s;
}

// Cache para evitar logar o mesmo erro de pacote multiplas vezes
// Usa um hash simples de opcode + primeiros 16 bytes + tamanho
static std::unordered_set<size_t>& getLoggedPacketsCache() {
	static std::unordered_set<size_t> cache;
	return cache;
}

static size_t computePacketHash(const uint8_t* data, size_t len, uint8_t opcode) {
	size_t hash = std::hash<uint8_t>{}(opcode);
	hash ^= std::hash<size_t>{}(len) << 1;
	// Hash dos primeiros 16 bytes
	for (size_t i = 0; i < std::min(len, size_t(16)); ++i) {
		hash ^= std::hash<uint8_t>{}(data[i]) << ((i % 8) + 2);
	}
	return hash;
}

void logException(NetworkMessage& msg, const std::exception& exception) {
	if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
		// Verifica se ja logamos este pacote exato
		size_t packetHash = computePacketHash(msg.getBufferData(), msg.getLength(), msg.getOpcode());
		auto& cache = getLoggedPacketsCache();

		if (cache.contains(packetHash)) {
			// Ja logamos este pacote, pular
			throw;
		}

		// Adiciona ao cache (limita tamanho do cache para evitar crescimento de memoria)
		if (cache.size() > 1000) {
			cache.clear();
		}
		cache.insert(packetHash);

		YellowLog log;
		log.out << std::format("[SERVER][{}] Exception: {} at pos {}/{}", msg.getOpcodeName(), exception.what(),
		                       msg.getBufferPosition(), msg.getLength());

		// Analise profissional de bytes mostrando todas as interpretacoes possiveis
		// Mostra do inicio do pacote ate o fim da mensagem, marcando a posicao do erro
		ttrace::utils::common::analyzePacketBytes(
		    "warn",
		    std::format("[SERVER][{}] PARSE ERROR (failed at pos {})", msg.getOpcodeName(), msg.getBufferPosition())
		        .c_str(),
		    msg.getFullMessageData(), msg.getFullMessageLength(),
		    msg.getCurrentPacketOffset(),  // Posicao de inicio do pacote na mensagem completa
		    msg.getBufferPosition()        // Posicao do erro
		);
	}

	throw;
}

static std::string joinQuoted(const std::vector<std::string>& v) {
	if (v.empty())
		return "[]";

	// calcula capacidade para evitar realocacoes
	size_t cap = 2;  // '[' e ']'
	for (const auto& s : v)
		cap += s.size() + 4;  // "'', " (4 chars) + conteudo
	std::string out;
	out.reserve(cap);

	out.push_back('[');
	for (size_t i = 0; i < v.size(); ++i) {
		if (i)
			out += ", ";
		out.push_back('\'');
		out += v[i];
		out.push_back('\'');
	}
	out.push_back(']');
	return out;
}

inline bool parseNoPayload(NetworkMessage& msg, bool printLog = true) {
	if (printLog) {
		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
			                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}
	}
	return true;
}

////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// PARSERS
////////////////////////////////////////////////////////////////////////////////////////////////////////////////

// Importa constantes da localizacao centralizada
using ttrace::utils::constants::MAP_HEIGHT;
using ttrace::utils::constants::MAP_INIT_SURFACE_LAYER;
using ttrace::utils::constants::MAP_LAYER_VIEW_LIMIT;
using ttrace::utils::constants::MAP_MAX_CLIENT_VIEW_PORT_X;
using ttrace::utils::constants::MAP_MAX_CLIENT_VIEW_PORT_Y;
using ttrace::utils::constants::MAP_MAX_LAYERS;
using ttrace::utils::constants::MAP_RANGE_BOTTOM;
using ttrace::utils::constants::MAP_RANGE_LEFT;
using ttrace::utils::constants::MAP_RANGE_RIGHT;
using ttrace::utils::constants::MAP_RANGE_TOP;
using ttrace::utils::constants::MAP_WIDTH;
using ttrace::utils::constants::OPENTIBIASERVER_TYPE;

// Estado global para rastrear a posicao do jogador para protocolo 14.05+ (onde a posicao nao e enviada nos pacotes de movimento)
// Isso e necessario para consumir corretamente todos os bytes ao parsear multiplos pacotes concatenados
// NOTA: 'static' aqui significa que esta variavel PERSISTE em TODAS as chamadas de parsing de pacotes durante a execucao do programa
// - Inicializada UMA VEZ no inicio do programa com {0, 0, 0}
// - MANTEM VALOR entre diferentes pacotes (ex: SERVER_MAP_DESCRIPTION -> MOVE_NORTH -> MOVE_EAST)
// - Atualizada por: serverSendMapDescription (SERVER_MAP_DESCRIPTION) e serverSendMapMove* (pacotes de movimento)
static Position g_centralPosition{0, 0, 0};

// [SYNC] extractGetOutfit
uint16_t getOutfit(NetworkMessage& msg, bool printLog = false) {
	try {
		uint16_t outfitLookType = msg.getU16();
		if (outfitLookType != 0) {
			uint8_t lookHead = msg.getU8();
			uint8_t lookBody = msg.getU8();
			uint8_t lookLegs = msg.getU8();
			uint8_t lookFeet = msg.getU8();
			uint8_t lookAddons = msg.getU8();

			if (printLog) {
				GreyLog log;
				log.out << std::format("[SERVER][getOutfit][{}] outfitLookType: {}, lookHead: {}, lookBody: {}, lookLegs: {}, "
				                       "lookFeet: {}, lookAddons: {}",
				                       msg.getOpcodeName(), outfitLookType, lookHead, lookBody, lookLegs, lookFeet, lookAddons);
			}

			// Captura outfit para o dashboard web
			ttrace::web::captureOutfit(outfitLookType, lookHead, lookBody, lookLegs, lookFeet, lookAddons);

			return outfitLookType;
		} else {
			uint16_t outfitLookTypeEx = msg.getU16();

			if (printLog) {
				GreyLog log;
				log.out << std::format("[SERVER][getOutfit][{}] lookType: {}, lookTypeEx: {}", msg.getOpcodeName(),
				                       outfitLookType, outfitLookTypeEx);
			}

			return outfitLookTypeEx;
		}
	} catch (const std::exception& e) {
		if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
			YellowLog log;
			log.out << std::format("[SERVER][getOutfit][{}] Exception: {} at pos {}/{}", msg.getOpcodeName(), e.what(),
			                       msg.getBufferPosition(), msg.getLength());
		}

		return 0;
	}
}

// [SYNC] extractGetMount
uint16_t getMount(NetworkMessage& msg, bool printLog = false, const bool noSkipWithoutMount = false) {
	try {
		uint16_t mountLooktype = msg.getU16();
		if (mountLooktype != 0 || noSkipWithoutMount) {
			uint8_t lookMountHead = msg.getU8();
			uint8_t lookMountBody = msg.getU8();
			uint8_t lookMountLegs = msg.getU8();
			uint8_t lookMountFeet = msg.getU8();

			if (printLog) {
				GreyLog log;
				log.out << std::format("[SERVER][getMount][{}] mountLooktype: {}, lookMountHead: {}, lookMountBody: {}, "
				                       "lookMountLegs: {}, lookMountFeet: {}",
				                       msg.getOpcodeName(), mountLooktype, lookMountHead, lookMountBody, lookMountLegs,
				                       lookMountFeet);
			}

		} else {
			if (printLog) {
				GreyLog log;
				log.out << std::format("[SERVER][getMount][{}] mountLooktype: {}", msg.getOpcodeName(), mountLooktype);
			}
		}

		return mountLooktype;

	} catch (const std::exception& e) {
		if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
			YellowLog log;
			log.out << std::format("[SERVER][getMount][{}] Exception: {} at pos {}/{}", msg.getOpcodeName(), e.what(),
			                       msg.getBufferPosition(), msg.getLength());
		}

		return 0;
	}
}

uint16_t getFamiliar(NetworkMessage& msg, bool printLog = false) {
	try {
		uint16_t lookFamiliar = msg.getU16();

		if (printLog) {
			GreyLog log;
			log.out << std::format("[SERVER][getFamiliar][{}] lookFamiliar: {}", msg.getOpcodeName(), lookFamiliar);
		}

		return lookFamiliar;

	} catch (const std::exception& e) {
		if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
			YellowLog log;
			log.out << std::format("[SERVER][getFamiliar][{}] Exception: {} at pos {}/{}", msg.getOpcodeName(), e.what(),
			                       msg.getBufferPosition(), msg.getLength());
		}

		return 0;
	}
}

// [SYNC] extractGetItem
uint16_t getItem(uint16_t itemId, NetworkMessage& msg, bool printLog = false) {
	try {
		if (itemId == 0) {
			itemId = msg.getU16();
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		if (!db.hasItem(itemId)) {
			if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
				RedLog log;
				log.out << std::format("[SERVER][getItem][{}] Unknown itemId: {} in ItemDatabase.", msg.getOpcodeName(),
				                       itemId);
			}
			return 0;
		}

		std::string itemNameDatabase = db.getItemName(itemId);
		const ItemType& item = db.getItemDatabase(itemId);

		uint8_t itemCount = 0;  // rastreado para captura do dashboard web

		if (item.stackable) {
			uint8_t count = msg.getU8();
			itemCount = count;

			if (printLog) {
				if (printLog) {
					GreyLog log;
					log.out << std::format("[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), count: {}",
					                       msg.getOpcodeName(), itemId, itemNameDatabase, count);
				}
			}
		}

		if (item.isFluidContainer || item.isSplash) {
			uint8_t fluidType = msg.getU8();

			if (printLog) {
				if (printLog) {
					GreyLog log;
					log.out << std::format("[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), fluidType: {}",
					                       msg.getOpcodeName(), itemId, itemNameDatabase, fluidType);
				}
			}
		}

		if (item.isContainer) {
			bool containerActived = true;
			if (OPENTIBIASERVER_TYPE == "CANARY") {
				const uint8_t peekContainerType = msg.peekU8();
				containerActived = false;
				// ContainerSpecial_t: None=0, ContentCounter=2, LootHighlight=4, Manager=9, QuiverLoot=11
				if (peekContainerType == 0 || peekContainerType == 2 || peekContainerType == 4 || peekContainerType == 9 ||
				    peekContainerType == 11) {
					if (printLog) {
						GreyLog log;
						log.out << std::format(
						    "[SERVER][getItem][{}][CANARY] itemId: {} (itemNameDatabase: '{}'), peekContainerType: {}",
						    msg.getOpcodeName(), itemId, itemNameDatabase, peekContainerType);
					}
					containerActived = true;
				} else {
					if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
						YellowLog yellowLog;
						yellowLog.out << std::format(
						    "[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), no object container in Canary!",
						    msg.getOpcodeName(), itemId, itemNameDatabase);
					}
				}
			}

			if (containerActived) {
				uint8_t containerType = msg.getU8();
				switch (containerType) {
				case 0: {
					if (printLog) {
						if (printLog) {
							GreyLog log;
							log.out << std::format("[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), containerType: {}",
							                       msg.getOpcodeName(), itemId, itemNameDatabase, containerType);
						}
					}

					break;
				}
				case 1: {  // LootContainer
					// CipSoft Real Tibia 15.24+: containerType=1 envia
					// 4 bytes adicionais (u32 LE, padrao observado:
					// 0x80000000) que nao existem em TFS/Canary/OTClient.
					// Semantica desconhecida — possivelmente flags de
					// loot / quick loot mode.
					uint32_t cipsoftUnknown1 = 0;
					if (OPENTIBIASERVER_TYPE == "CIPSOFT") {
						cipsoftUnknown1 = msg.getU32();
					}

					if (printLog) {
						GreyLog log;
						log.out << std::format("[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), containerType: {} "
						                       "(LootContainer), cipsoftUnknown1: 0x{:08X}",
						                       msg.getOpcodeName(), itemId, itemNameDatabase, containerType, cipsoftUnknown1);
					}

					break;
				}
				case 2: {  // Quiver
					uint32_t quiverAmount = msg.getU32();

					if (printLog) {
						if (printLog) {
							GreyLog log;
							log.out << std::format(
							    "[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), containerType: {}, quiverAmount: {}",
							    msg.getOpcodeName(), itemId, itemNameDatabase, containerType, quiverAmount);
						}
					}

					break;
				}
				case 3: {  // ManagerUnknown
					uint32_t managerLoot = msg.getU32();
					uint32_t managerObtain = msg.getU32();

					if (printLog) {
						if (printLog) {
							GreyLog log;
							log.out << std::format("[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), containerType: {}, "
							                       "managerLoot: {}, managerObtain: {}",
							                       msg.getOpcodeName(), itemId, itemNameDatabase, containerType, managerLoot,
							                       managerObtain);
						}
					}

					break;
				}
				case 4: {  // Loot Highlight

					if (printLog) {
						if (printLog) {
							GreyLog log;
							log.out << std::format("[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), containerType: {}",
							                       msg.getOpcodeName(), itemId, itemNameDatabase, containerType);
						}
					}

					break;
				}
				case 8: {  // Obtain (Canary default - no extra bytes)
					if (printLog) {
						GreyLog log;
						log.out << std::format(
						    "[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), containerType: {} (Obtain)",
						    msg.getOpcodeName(), itemId, itemNameDatabase, containerType);
					}

					break;
				}
				case 9: {  // Manager
					uint32_t managerLoot = msg.getU32();
					uint32_t managerObtain = msg.getU32();

					if (printLog) {
						if (printLog) {
							GreyLog log;
							log.out << std::format("[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), containerType: {}, "
							                       "managerLoot: {}, managerObtain: {}",
							                       msg.getOpcodeName(), itemId, itemNameDatabase, containerType, managerLoot,
							                       managerObtain);
						}
					}

					break;
				}
				case 10: {
					uint32_t unknown1 = msg.getU32();
					uint32_t unknown2 = msg.getU32();

					if (printLog) {
						if (printLog) {
							GreyLog log;
							log.out << std::format("[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), containerType: {}, "
							                       "unknown1: {}, unknown2: {}",
							                       msg.getOpcodeName(), itemId, itemNameDatabase, containerType, unknown1, unknown2);
						}
					}

					break;
				}
				case 11: {
					uint32_t lootFlags = msg.getU32();
					uint32_t ammoTotal = msg.getU32();
					uint32_t obtainFlags = msg.getU32();

					if (printLog) {
						if (printLog) {
							GreyLog log;
							log.out << std::format("[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), containerType: {}, "
							                       "lootFlags: {}, ammoTotal: {}, obtainFlags: {}",
							                       msg.getOpcodeName(), itemId, itemNameDatabase, containerType, lootFlags, ammoTotal,
							                       obtainFlags);
						}
					}

					break;
				}
				default: {
					if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
						YellowLog yellowLog;
						yellowLog.out << std::format(
						    "[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), unknown containerType: {}",
						    msg.getOpcodeName(), itemId, itemNameDatabase, containerType);
					}

					break;
				}
				}
			}
		}

		if (item.isPodium) {
			getOutfit(msg);
			getMount(msg);

			uint8_t lookDirection = msg.getU8();
			bool podiumVisible = msg.getBool();

			if (printLog) {
				if (printLog) {
					GreyLog log;
					log.out << std::format(
					    "[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), lookDirection: {}, podiumVisible: {}",
					    msg.getOpcodeName(), itemId, itemNameDatabase, lookDirection, podiumVisible ? "true" : "false");
				}
			}
		}

		if (item.upgradeClassification > 0) {
			uint8_t tier = msg.getU8();

			if (printLog) {
				if (printLog) {
					GreyLog log;
					log.out << std::format("[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), tier: {}",
					                       msg.getOpcodeName(), itemId, itemNameDatabase, tier);
				}
			}
		}

		if ((item.clockExpire || item.expire || item.expireStop)) {
			uint32_t decayTime = msg.getU32();
			bool isTimerBrandNew = msg.getBool();

			if (printLog) {
				if (printLog) {
					GreyLog log;
					log.out << std::format(
					    "[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), decayTime: {}, isTimerBrandNew: {}",
					    msg.getOpcodeName(), itemId, itemNameDatabase, decayTime, isTimerBrandNew ? "true" : "false");
				}
			}
		}

		if (item.wearOut) {
			uint32_t charges = msg.getU32();
			bool isChargeBrandNew = msg.getBool();

			if (printLog) {
				if (printLog) {
					GreyLog log;
					log.out << std::format(
					    "[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), charges: {}, isChargeBrandNew: {}",
					    msg.getOpcodeName(), itemId, itemNameDatabase, charges, isChargeBrandNew ? "true" : "false");
				}
			}
		}

		if (item.isDecoKit) {  // deco_kit = 57 in TFS / wrapkit = 57 in Canary
			uint16_t decoKitId = msg.getU16();

			if (printLog) {
				if (printLog) {
					GreyLog log;
					log.out << std::format("[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), decoKitId: {}",
					                       msg.getOpcodeName(), itemId, itemNameDatabase, decoKitId);
				}
			}
		}

		// OTCR: shader do item (feature 101), gravado pelo Canary no fim de todo item
		const std::string itemShader = ttrace::protocol::otcr::readItemExtras(msg);
		if (printLog && !itemShader.empty()) {
			GreyLog log;
			log.out << std::format("[SERVER][getItem][{}] itemId: {} (itemNameDatabase: '{}'), shader: '{}'",
			                       msg.getOpcodeName(), itemId, itemNameDatabase, itemShader);
		}

		// Captura item para o dashboard web
		ttrace::web::captureItem(itemId, itemNameDatabase, item.isContainer, item.stackable, itemCount);

		return itemId;

	} catch (const std::exception& e) {
		if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
			YellowLog log;
			log.out << std::format("[SERVER][getItem][{}] Exception: {} at pos {}/{}", msg.getOpcodeName(), e.what(),
			                       msg.getBufferPosition(), msg.getLength());
		}

		return 0;
	}
}

// [SYNC] extractGetCreatureIcon
void getCreatureIcon(NetworkMessage& msg, bool printLog = false) {
	try {
		uint8_t count = msg.getU8();
		for (auto i = 0; i < count; ++i) {
			uint8_t icon = msg.getU8();
			uint8_t iconCategory = msg.getU8();
			uint16_t iconCount = msg.getU16();

			if (printLog) {
				GreyLog log;
				log.out << std::format("- [SERVER][getCreatureIcon][{}] [{}], icon: {}, iconCategory: {}, iconCount: {}",
				                       msg.getOpcodeName(), i + 1, icon, iconCategory, iconCount);
			}
		}

	} catch (const std::exception& e) {
		if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
			YellowLog log;
			log.out << std::format("[SERVER][getCreatureIcon][{}] Exception: {} at pos {}/{}", msg.getOpcodeName(), e.what(),
			                       msg.getBufferPosition(), msg.getLength());
		}
	}
}

// [SYNC] extractGetCreature
void getCreature(uint16_t type, NetworkMessage& msg, bool printLog = false) {
	try {
		// Se o tipo ainda nao foi lido, ler do pacote
		if (type == 0) {
			type = msg.getU16();
		}

		uint32_t creatureId = 0;
		uint32_t remove = 0;
		uint8_t creatureType = 0;
		uint32_t masterId = 0;
		std::string creatureName = "";

		if (type == CreatureInstanceType::OUTDATED_CREATURE || type == CreatureInstanceType::UNKNOWN_CREATURE) {
			if (type == CreatureInstanceType::OUTDATED_CREATURE) {
				creatureId = msg.getU32();
			} else if (type == CreatureInstanceType::UNKNOWN_CREATURE) {
				remove = msg.getU32();
				creatureId = msg.getU32();
				creatureType = msg.getU8();

				if (creatureType == CreatureTypeEnums::CREATURETYPE_SUMMON_PLAYER) {
					masterId = msg.getU32();
					creatureType = 4;
				}

				creatureName = msg.getString();
			}

			uint8_t healthPercent = msg.getU8();
			uint8_t direction = msg.getU8();

			getOutfit(msg);
			getMount(msg);
			ttrace::protocol::otcr::readOutfitExtras(msg);

			uint8_t lightInfoLevel = msg.getU8();
			uint8_t lightInfoColor = msg.getU8();
			uint16_t stepSpeed = msg.getU16();

			getCreatureIcon(msg);

			uint8_t skullClient = msg.getU8();
			uint8_t partyShield = msg.getU8();
			uint8_t guildEmblem = 0;

			if (type != CreatureInstanceType::OUTDATED_CREATURE) {
				guildEmblem = msg.getU8();
			}

			uint8_t creatureType2 = msg.getU8();
			if (creatureType2 == CreatureTypeEnums::CREATURETYPE_SUMMON_PLAYER) {
				masterId = msg.getU32();
			}

			uint8_t vocationClientId = 0;
			if (creatureType2 == CreatureTypeEnums::CREATURETYPE_PLAYER) {
				vocationClientId = msg.getU8();
			}

			uint8_t speechBubble = msg.getU8();
			uint8_t markUnmarked = msg.getU8();
			uint8_t inspectionType = msg.getU8();
			bool canWalkthroughEx = msg.getBool();
			ttrace::protocol::otcr::readCreatureExtras(msg);

			if (printLog) {
				if (printLog) {
					GreyLog log;
					log.out << std::format("[SERVER][getCreature][{}] type: {}, creatureId: {}, remove: {}, creatureType: {}, "
					                       "masterId: {}, creatureName: '{}', "
					                       "healthPercent: {}, direction: {}, lightInfoLevel: {}, lightInfoColor: {}, stepSpeed: "
					                       "{}, skullClient: {}, "
					                       "partyShield: {}, guildEmblem: {}, creatureType2: {}, vocationClientId: {}, "
					                       "speechBubble: {}, markUnmarked: {}, "
					                       "inspectionType: {}, canWalkthroughEx: {}",
					                       msg.getOpcodeName(), type, creatureId, remove, creatureType, masterId, creatureName,
					                       healthPercent, direction, lightInfoLevel, lightInfoColor, stepSpeed, skullClient,
					                       partyShield, guildEmblem, creatureType2, vocationClientId, speechBubble, markUnmarked,
					                       inspectionType, canWalkthroughEx ? "true" : "false");
				}
			}
		} else if (type == CreatureInstanceType::CREATURE) {
			creatureId = msg.getU32();
			uint8_t direction = msg.getU8();
			bool canWalkthroughEx = msg.getBool();

			if (printLog) {
				if (printLog) {
					GreyLog log;
					log.out << std::format(
					    "[SERVER][getCreature][{}] type: {}, creatureId: {}, direction: {}, canWalkthroughEx: {}",
					    msg.getOpcodeName(), type, creatureId, direction, canWalkthroughEx ? "true" : "false");
				}
			}
		}

	} catch (const std::exception& e) {
		if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
			YellowLog log;
			log.out << std::format("[SERVER][getCreature][{}] Exception: {} at pos {}/{}", msg.getOpcodeName(), e.what(),
			                       msg.getBufferPosition(), msg.getLength());
		}
	}
}

// [SYNC] extractGetThing
uint16_t getThing(NetworkMessage& msg, bool printLog = false) {
	const uint16_t thingId = msg.getU16();
	if (thingId == 0) {
		if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
			RedLog log;
			log.out << std::format("getThing: invalid thing id.");
		}
		return thingId;
	}

	// Verifica se e criatura ou item baseado no ID
	if (thingId == CreatureInstanceType::UNKNOWN_CREATURE || thingId == CreatureInstanceType::OUTDATED_CREATURE ||
	    thingId == CreatureInstanceType::CREATURE) {
		getCreature(thingId, msg, printLog);
	} else {
		getItem(thingId, msg, printLog);
	}

	return thingId;
}

void skipDailyRewardDay(NetworkMessage& msg, bool printLog = true) {
	const uint8_t redeemMode = msg.getU8();  // 1 = select from list, 2 = redeem all (bundle)
	if (redeemMode == 1) {
		const uint8_t itemsToSelect = msg.getU8();  // how many the player may pick
		const uint8_t itemListSize = msg.getU8();
		if (printLog) {
			GreenLog log;
			log.out << std::format("    [RewardDay] redeemMode: 1 (select), itemsToSelect: {}, items: {}", itemsToSelect,
			                       itemListSize);
		}
		for (auto i = 0; i < itemListSize; ++i) {
			const uint16_t itemId = msg.getU16();
			const std::string itemName = msg.getString();
			const uint32_t itemWeight = msg.getU32();
			if (printLog) {
				GreenLog log;
				log.out << std::format("      [{}] itemId: {}, name: '{}', weight: {}", i, itemId, itemName, itemWeight);
			}
		}
	} else if (redeemMode == 2) {
		const uint8_t itemListSize = msg.getU8();
		if (printLog) {
			GreenLog log;
			log.out << std::format("    [RewardDay] redeemMode: 2 (bundle), items: {}", itemListSize);
		}
		for (auto i = 0; i < itemListSize; ++i) {
			const uint8_t bundleType = msg.getU8();  // 1 = item, 2 = prey wildcards, 3 = xp boost
			switch (bundleType) {
			case 1: {  // Regular item
				const uint16_t itemId = msg.getU16();
				const std::string itemName = msg.getString();
				const uint8_t itemCount = msg.getU8();
				if (printLog) {
					GreenLog log;
					log.out << std::format("      [{}] bundleType: 1 (item), itemId: {}, name: '{}', count: {}", i, itemId,
					                       itemName, itemCount);
				}
				break;
			}
			case 2: {  // Prey Wildcards
				const uint8_t wildcardCount = msg.getU8();
				if (printLog) {
					GreenLog log;
					log.out << std::format("      [{}] bundleType: 2 (wildcards), count: {}", i, wildcardCount);
				}
				break;
			}
			case 3: {  // XP Boost
				const uint16_t boostMinutes = msg.getU16();
				if (OPENTIBIASERVER_TYPE == "CIPSOFT") {
					// CipSoft Real Tibia 15.24+: payload e apenas u16 minutes.
					// Ver docs/LOGIN_SEQUENCE.md / pacote #20 (DAILY_REWARD).
					if (printLog) {
						GreenLog log;
						log.out << std::format("      [{}] bundleType: 3 (xpBoost), minutes: {}", i, boostMinutes);
					}
				} else {
					// TFS / Canary classico: ainda leem name + count.
					const std::string boostName = msg.getString();
					const uint8_t boostCount = msg.getU8();
					if (printLog) {
						GreenLog log;
						log.out << std::format("      [{}] bundleType: 3 (xpBoost), minutes: {}, name: '{}', count: {}", i,
						                       boostMinutes, boostName, boostCount);
					}
				}
				break;
			}
			default:
				break;
			}
		}
	}
}

// Canary addImbuementInfo: U32 id + Str name + Str desc + U8 category + U16 icon
// + U32 duration + U8 itemCount + [U16 itemId + Str name + U16 count] + U32 cost
void skipImbuementEntry(NetworkMessage& msg, bool printLog = true) {
	const uint32_t imbuementId = msg.getU32();
	const std::string imbuementName = msg.getString();
	const std::string description = msg.getString();
	const uint8_t category = msg.getU8();  // 0=Basic, 1=Intricate, 2=Powerful
	const uint16_t iconId = msg.getU16();
	const uint32_t duration = msg.getU32();

	if (printLog) {
		const char* categoryName = category == 0   ? "Basic"
		                           : category == 1 ? "Intricate"
		                           : category == 2 ? "Powerful"
		                                           : "Unknown";
		GreenLog log;
		log.out << std::format("        [Imbuement] id: {}, name: '{}', category: {} ({}), iconId: {}, duration: {}s",
		                       imbuementId, imbuementName, category, categoryName, iconId, duration);
	}

	const uint8_t itemCount = msg.getU8();
	for (auto i = 0; i < itemCount; ++i) {
		const uint16_t sourceItemId = msg.getU16();
		const std::string sourceItemName = msg.getString();
		const uint16_t requiredCount = msg.getU16();
		if (printLog) {
			GreenLog log;
			log.out << std::format("          [Source {}] itemId: {}, name: '{}', required: {}", i, sourceItemId,
			                       sourceItemName, requiredCount);
		}
	}

	const uint32_t baseCost = msg.getU32();
	if (printLog) {
		GreenLog log;
		log.out << std::format("        --- cost: {}", baseCost);
	}
}

struct MappedThing {
	bool valid = false;
	bool isCreature = false;
	Position position{};
	uint8_t stackPos = 0;
	uint32_t creatureId = 0;
};

// [EXTRACTOR-SYNC] Referencia para: src/extractor/PacketParser.cpp::getMappedThing()
// CRITICO: Usado em TILE_TRANSFORM e MOVE_CREATURE
// Se modificar aqui, DEVE atualizar o extractor imediatamente!
MappedThing readMappedThing(NetworkMessage& msg) {
	MappedThing mapped;

	uint16_t x = msg.getU16();
	if (x != 0xFFFF) {
		// Formato de posicao: x, y, z, stackPos
		mapped.valid = true;
		mapped.isCreature = false;
		mapped.position.x = x;
		mapped.position.y = msg.getU16();
		mapped.position.z = msg.getU8();
		mapped.stackPos = msg.getU8();
	} else {
		// Formato de criatura: 0xFFFF seguido de creatureId
		mapped.valid = true;
		mapped.isCreature = true;
	}

	return mapped;
}

// [SYNC] extractGetTileDescription
int getTileDescription(NetworkMessage& msg, const Position& position) {
	for (auto stackPos = 0; stackPos < 256; ++stackPos) {
		// Marcador de fim de tile (0xFF00 - 0xFFFF)
		if (msg.peekU16() >= 0xff00) {
			return msg.getU16() & 0xff;
		}

		// Limite de seguranca: tiles nao devem ter mais de 10 objetos
		if (stackPos > 10) {
			if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
				RedLog log;
				log.out << std::format("getTileDescription: too many things, posX={}, posY={}, posZ={}, stackpos={}",
				                       position.x, position.y, position.z, stackPos);
			}
		}

		getThing(msg);
	}

	return 0;
}

// [SYNC] extractGetFloorDescription
int getFloorDescription(NetworkMessage& msg, int positionX, int positionY, int positionZ, int width, int height,
                        int offset, int skip) {
	for (auto x = 0; x < width; ++x) {
		for (auto y = 0; y < height; ++y) {
			const Position tilePos(static_cast<uint16_t>(positionX + x + offset),
			                       static_cast<uint16_t>(positionY + y + offset), static_cast<uint8_t>(positionZ));

			if (skip == 0) {
				skip = getTileDescription(msg, tilePos);
			} else {
				--skip;
			}
		}
	}

	return skip;
}

void getMapDescription(int positionX, int positionY, int positionZ, int width, int height, NetworkMessage& msg) {
	int startPositionZ;
	int endPositionZ;
	int positionZStep;

	// Determina quais andares ler baseado no andar atual
	if (positionZ > MAP_INIT_SURFACE_LAYER) {
		// Subterraneo (andares 8-15): le 2 andares acima e 2 abaixo
		startPositionZ = positionZ - MAP_LAYER_VIEW_LIMIT;
		endPositionZ = std::min<int>(MAP_MAX_LAYERS - 1, positionZ + MAP_LAYER_VIEW_LIMIT);
		positionZStep = 1;
	} else {
		// Superficie e acima (andares 0-7): le de 7 ate 0 (descendente)
		startPositionZ = MAP_INIT_SURFACE_LAYER;
		endPositionZ = 0;
		positionZStep = -1;
	}

	int skip = 0;
	for (auto z = startPositionZ; z != (endPositionZ + positionZStep); z += positionZStep) {
		skip = getFloorDescription(msg, positionX, positionY, z, width, height, positionZ - z, skip);
	}
}

////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// PARSERS DE PACOTES DO SERVIDOR (ORGANIZADOS POR OPCODE)
////////////////////////////////////////////////////////////////////////////////////////////////////////////////

// SERVER_LOGIN_OR_PENDING_STATE // 0x0A // 10 // REVISADO VERSION 1511
void serverSendLoginOrPendingState(NetworkMessage& msg, bool printLog = true) {
	try {
		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- NO PAYLOAD.",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendGmActions(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		// CipSoft Real Tibia 15.24+ reaproveitou 0x0B para enviar um session
		// UUID (getString). Layout: u16 length (=36) + 36 chars UUID. Ver
		// docs/LOGIN_SEQUENCE.md.
		if (OPENTIBIASERVER_TYPE == "CIPSOFT" && protocolVersion >= 1524) {
			const std::string sessionUuid = msg.getString();
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- sessionUuid: '{}'",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
				                       sessionUuid);
			}
			return;
		}

		uint8_t reasonCount = 0;
		if (protocolVersion >= 850) {
			reasonCount = 20;
		} else if (protocolVersion >= 840) {
			reasonCount = 23;
		} else {
			reasonCount = 32;
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- reasons: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), reasonCount);
		}

		for (auto i = 0; i < reasonCount; ++i) {
			uint8_t reason = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- reason: {}", reason);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendEnterGame(NetworkMessage& msg, bool printLog = true) {
	try {
		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- NO PAYLOAD.",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendUpdateNeeded(NetworkMessage& msg, bool printLog = true) {
	try {
		const std::string url = msg.getString();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- url: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), url);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_LOGIN_ERROR // 0x14 // 20
// Canary 15.24+: adicionado byte de "reason" apos a string da mensagem.
// Valores conhecidos: 0 = Default, 1 = Notice, 2 = Outdated (client mostra
// "Your client version is too old. Restart Tibia to update your client").
// Em versoes < 1524 o pacote termina apos a string.
void serverSendLoginError(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());
		std::string message = msg.getString();

		uint8_t reason = 0;
		bool hasReason = protocolVersion >= 1524;
		if (hasReason) {
			reason = msg.getU8();
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- message: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), message);
			if (hasReason) {
				log.out << std::format("\n--- reason: {} ({})", static_cast<unsigned>(reason),
				                       reason == 0   ? "Default"
				                       : reason == 1 ? "Notice"
				                       : reason == 2 ? "Outdated"
				                                     : "Unknown");
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendLoginWait(NetworkMessage& msg, bool printLog = true) {
	try {
		std::string message = msg.getString();
		uint8_t time = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- message: '{}', time: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), message,
			                       time);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_LOGIN_SUCCESS // 0x17 // 23 // REVISADO VERSION 1511
void serverSendLoginSuccess(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint32_t playerId = msg.getU32();
		const uint16_t serverBeat = msg.getU16();

		const double speedA = msg.getDouble();
		const double speedB = msg.getDouble();
		const double speedC = msg.getDouble();

		const uint8_t canChangePvpFrame = msg.getU8();
		const uint8_t expertModeEnabled = msg.getU8();

		const std::string storeImagesUrl = msg.getString();
		const uint16_t coinPacketSize = msg.getU16();

		const bool exivaButtonEnabled = msg.getBool();

		if (printLog) {
			GreenLog log;
			log.out << std::format(
			    "[SERVER] Opcode: 0x{:02X} ({}) - {}"
			    "\n--- playerId: {}, beat: {}, speedLaw: ({}, {}, {})"
			    "\n--- canChangePvpFrame: {}, expertMode: {}, storeUrl: '{}', coinPacket: {}, exivaButtonEnabled: {}",
			    msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), playerId, serverBeat, speedA,
			    speedB, speedC, canChangePvpFrame, expertModeEnabled, storeImagesUrl, coinPacketSize,
			    exivaButtonEnabled ? "enabled" : "disabled");
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendSessionEnd(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t reason = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- reason: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), reason);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendStoreButtonIndicators(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t saleBannerVisible = msg.getU8();
		const uint8_t newBannerVisible = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- saleBannerVisible: {}, newBannerVisible: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       saleBannerVisible, newBannerVisible);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_BUG_REPORT // 0x1A // 26 // REVISADO VERSION 1511
void serverSendBugReport(NetworkMessage& msg, bool printLog = true) {
	try {
		const bool bugReport = msg.getBool();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- bug report: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       bugReport ? "enabled" : "disabled");
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_LOGIN_CHALLENGE // 0x1F // 31 // REVISADO OTCLIENT E CANARY >=1405
void serverSendLoginChallenge(NetworkMessage& msg, bool printLog = true) {
	try {
		// Referencia: otclient/src/client/protocolgameparse.cpp:1330 (parseLoginChallenge)
		// Layout: u32 timestamp + u8 random + (if version >= 1405) skip 1 byte
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		const uint32_t timestamp = msg.getU32();
		const uint8_t randomNumber = msg.getU8();

		/*if (protocolVersion >= 1405) {
			(void)msg.getU8(); // unused byte adicionado em 14.05
		}*/

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- timestamp: {}, random: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), timestamp,
			                       randomNumber);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendDeath(NetworkMessage& msg, bool printLog = true) {
	try {
		// Referencia: otclient/src/client/protocolgameparse.cpp:1342 (parseDeath)
		// Feature gates:
		//   GameDeathType       >= 1055  (deathType U8)
		//   GamePenalityOnDeath >= 862   (penalty U8; somente se deathType == DeathRegular == 0)
		//   >= 1281             canUseDeathRedemption U8
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		uint8_t deathType = 0;  // Otc::DeathRegular
		if (protocolVersion >= 1055) {
			deathType = msg.getU8();
		}

		std::optional<uint8_t> penalty;
		if (protocolVersion >= 862 && deathType == 0) {
			penalty = msg.getU8();
		}

		std::optional<uint8_t> canUseRedemption;
		if (protocolVersion >= 1281) {
			canUseRedemption = msg.getU8();
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- type: {}, penalty: {}, redemption: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), deathType,
			                       penalty.has_value() ? std::to_string(*penalty) : "n/a",
			                       canUseRedemption.has_value() ? std::to_string(*canUseRedemption) : "n/a");
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendSupplyStash(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint16_t itemsSize = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- items: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemsSize);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		for (auto i = 0; i < itemsSize; ++i) {
			const uint16_t itemId = msg.getU16();
			const uint32_t itemCount = msg.getU32();

			if (printLog) {
				std::string itemNameDatabase = db.getItemName(itemId);

				GreenLog log;
				log.out << std::format("- [{}]: itemId: {} (itemNameDatabase: '{}'), itemCount: {}", i + 1, itemId,
				                       itemNameDatabase, itemCount);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendSpecialContainer(NetworkMessage& msg, bool printLog = true) {
	try {
		const bool supplyStashAvailable = msg.getBool();
		bool marketAvailable = msg.getBool();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- stash: {}, market: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       supplyStashAvailable, marketAvailable);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendPartyAnalyzer(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint32_t startTime = msg.getU32();
		const uint32_t leaderId = msg.getU32();
		const uint8_t lootType = msg.getU8();

		const uint8_t memberCount = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- start: {}, leader: {}, lootType: {}, members: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), startTime,
			                       leaderId, lootType, memberCount);
		}

		ttrace::web::CapturedPartyAnalyzerEvent partyEvent;
		partyEvent.startTime = startTime;
		partyEvent.leaderId = leaderId;
		partyEvent.lootType = lootType;

		for (auto i = 0; i < memberCount; ++i) {
			uint32_t memberId = msg.getU32();
			uint8_t isOnline = msg.getU8();
			uint64_t lootPrice = msg.getU64();
			uint64_t supplyPrice = msg.getU64();
			uint64_t damage = msg.getU64();
			uint64_t healing = msg.getU64();

			partyEvent.members.push_back({memberId, "", isOnline != 0, lootPrice, supplyPrice, damage, healing});

			if (printLog) {
				GreenLog log;
				log.out << std::format("- Member [{}]: id = {}, online = {}, loot = {}, supply = {}, damage = {}, healing = {}",
				                       i + 1, memberId, isOnline, lootPrice, supplyPrice, damage, healing);
			}
		}

		const bool hasNames = msg.getBool();
		if (hasNames) {
			const uint8_t nameCount = msg.getU8();
			for (auto i = 0; i < nameCount; ++i) {
				uint32_t memberId = msg.getU32();
				std::string memberName = msg.getString();

				// Associa nome ao membro pelo ID
				for (auto& m : partyEvent.members) {
					if (m.memberId == memberId) {
						m.name = memberName;
						break;
					}
				}

				if (printLog) {
					GreenLog log;
					log.out << std::format("- Name [{}]: id = {}, name = '{}'", i + 1, memberId, memberName);
				}
			}
		}

		ttrace::web::capturePartyAnalyzerEvent(partyEvent);

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendTeamFinderLeader(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t reset = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- reset: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), reset);
		}

		if (reset != 0) {
			return;
		}

		uint16_t minLevel = msg.getU16();
		uint16_t maxLevel = msg.getU16();
		uint8_t vocationIDs = msg.getU8();
		uint16_t teamSlots = msg.getU16();
		uint16_t freeSlots = msg.getU16();
		uint32_t timestamp = msg.getU32();
		uint8_t teamType = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("--- minLevel: {}, maxLevel: {}, vocationIDs: {}, teamSlots: {}, freeSlots: {}"
			                       "\n--- timestamp: {}, teamType: {}",
			                       minLevel, maxLevel, vocationIDs, teamSlots, freeSlots, timestamp, teamType);
		}

		switch (teamType) {
		case 1: {
			uint16_t bossID = msg.getU16();
			if (printLog) {
				GreenLog log;
				log.out << std::format("--- teamType: Boss Hunt, bossID: {}", bossID);
			}
			break;
		}
		case 2: {
			uint16_t huntType = msg.getU16();
			uint16_t huntArea = msg.getU16();
			if (printLog) {
				GreenLog log;
				log.out << std::format("--- teamType: Hunt, huntType: {}, huntArea: {}", huntType, huntArea);
			}
			break;
		}
		case 3: {
			uint16_t questID = msg.getU16();
			if (printLog) {
				GreenLog log;
				log.out << std::format("--- teamType: Quest, questID: {}", questID);
			}
			break;
		}
		default:
			break;
		}

		// Membros (inclui o lider)
		uint16_t membersCount = msg.getU16();
		for (auto i = 0; i < membersCount; ++i) {
			uint32_t memberGUID = msg.getU32();
			std::string memberName = msg.getString();
			uint16_t memberLevel = msg.getU16();
			uint8_t memberVocation = msg.getU8();
			uint8_t memberStatus = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- Member [{}]: guid = {}, name = '{}', level = {}, vocation = {}, status = {}", i + 1,
				                       memberGUID, memberName, memberLevel, memberVocation, memberStatus);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendTeamFinderList(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t throttled = msg.getU8();
		uint16_t teamCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- throttled: {}, teamCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), throttled,
			                       teamCount);
		}

		for (auto i = 0; i < teamCount; ++i) {
			uint32_t leaderGUID = msg.getU32();
			std::string leaderName = msg.getString();
			uint16_t minLevel = msg.getU16();
			uint16_t maxLevel = msg.getU16();
			uint8_t vocationIDs = msg.getU8();
			uint16_t teamSlots = msg.getU16();
			uint16_t currentMembers = msg.getU16();
			uint32_t timestamp = msg.getU32();
			uint8_t teamType = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format(
				    "- Team [{}]: leader = '{}' (guid: {}), level: {}-{}, vocIDs: {}, slots: {}/{}, timestamp: {}", i + 1,
				    leaderName, leaderGUID, minLevel, maxLevel, vocationIDs, currentMembers, teamSlots, timestamp);
			}

			switch (teamType) {
			case 1: {
				uint16_t bossID = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("  --- teamType: Boss Hunt, bossID: {}", bossID);
				}
				break;
			}
			case 2: {
				uint16_t huntType = msg.getU16();
				uint16_t huntArea = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("  --- teamType: Hunt, huntType: {}, huntArea: {}", huntType, huntArea);
				}
				break;
			}
			case 3: {
				uint16_t questID = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("  --- teamType: Quest, questID: {}", questID);
				}
				break;
			}
			default:
				break;
			}

			uint8_t playerStatus = msg.getU8();
			if (printLog) {
				GreenLog log;
				log.out << std::format("  --- playerStatus: {}", playerStatus);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendExtendedOpcode(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t opcode = msg.getU8();
		std::string buffer = msg.getString();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- extOpcode: {}, bufferLen: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), opcode,
			                       buffer.length());
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendChangeMapAwareRange(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t xRange = msg.getU8();
		uint8_t yRange = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- xRange: {}, yRange: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), xRange,
			                       yRange);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendAttachedEffect(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t creatureId = msg.getU32();
		uint16_t effectId = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {}, effectId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       effectId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendDetachEffect(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t creatureId = msg.getU32();
		uint16_t effectId = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {}, effectId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       effectId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCreatureShader(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t creatureId = msg.getU32();
		std::string shaderName = msg.getString();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {}, shaderName: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       shaderName);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendMapShader(NetworkMessage& msg, bool printLog = true) {
	try {
		std::string shaderName = msg.getString();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- shaderName: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), shaderName);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCreatureTyping(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t creatureId = msg.getU32();
		uint8_t isTyping = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {}, isTyping: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       isTyping);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendFeatures(NetworkMessage& msg, bool printLog = true) {
	try {
		auto& otcFeatureManager = ttrace::protocol::OTClientFeatureManager::getInstance();

		uint16_t featureCount = msg.getU16();
		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER][OTC_FEATURES][Opcode: 0x{:02X}] CUSTOM OTClient features count: {}",
			                       msg.getOpcode(), featureCount);
		}

		for (int i = 0; i < featureCount; ++i) {
			// Canary sendOTCRFeatures e OTClient parseFeatures: id da feature em 1 byte, depois 1 byte enabled
			uint16_t featureId = msg.getU8();
			uint8_t enabled = msg.getU8();

			// Armazena estado da feature CUSTOMIZADA do OTClient no OTClientFeatureManager
			if (enabled) {
				otcFeatureManager.enableFeature(static_cast<ttrace::protocol::enums::OTClientFeature>(featureId));
			} else {
				otcFeatureManager.disableFeature(static_cast<ttrace::protocol::enums::OTClientFeature>(featureId));
			}

			// Loga features CUSTOMIZADAS conhecidas do OTClient pelo nome
			std::string featureName = "UNKNOWN_OTC_FEATURE";
			if (featureId == 118) {
				featureName = "OTC_GameWingsAurasEffectsShader";
			} else if (featureId == 103) {
				featureName = "OTC_GameCreatureAttachedEffect";
			} else if (featureId == 101) {
				featureName = "OTC_GameItemShader";
			} else if (featureId == 102) {
				featureName = "OTC_GameCreatureShader";
			} else if (featureId == 59) {
				featureName = "OTC_GameEnhancedAnimations";
			} else if (featureId == 60) {
				featureName = "OTC_GameOGLInformation";
			}

			{
				if (printLog) {
					GreenLog log;
					log.out << std::format("[OTC] CUSTOM Feature[{}]: ID={} ({}) enabled={}", i, featureId, featureName,
					                       enabled != 0);
				}
			}
		}

		{
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER][OTC_FEATURES] Total CUSTOM OTClient features enabled: {}",
				                       otcFeatureManager.getEnabledCount());
			}
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendFloorDescription(NetworkMessage& msg, bool printLog = true) {
	try {
		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
			                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

		while (msg.getBufferPosition() < msg.getLength()) {
			uint8_t skipByte = msg.getU8();
			if (skipByte == 0xFF) {
				break;
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_TASK_BOARD // 0x5B // 91
void serverSendTaskBoard(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t taskBoardType = msg.getU8();

		const auto opt = magic_enum::enum_cast<TaskBoardEnums>(taskBoardType);
		const std::string_view taskBoardTypeName = opt ? magic_enum::enum_name(*opt) : "UNKNOWN";

		if (printLog) {
			MagentaLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- taskBoardType: {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       taskBoardTypeName, taskBoardType);
		}

		if (taskBoardType == 0) {  // bounty task
			const uint8_t creatureListSize = msg.getU8();

			if (printLog) {
				MagentaLog log;
				log.out << std::format("\n--- creatureListSize: {} ", creatureListSize);
			}

			for (auto i = 0; i < creatureListSize; ++i) {
				const uint8_t index = msg.getU8();
				const uint16_t raceId = msg.getU16();
				const uint16_t requiredKills = msg.getU16();
				const uint32_t rewardExp = msg.getU32();
				const uint8_t rewardBountyPoints = msg.getU8();
				const uint16_t currentKills = msg.getU16();
				const uint8_t claimRewardType = msg.getU8();
				const uint8_t taskGrade = msg.getU8();

				if (printLog) {
					std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);
					MagentaLog log;
					log.out << std::format("\n-- [{}] raceId: {} ({}), requiredKills: {}, rewardExp: {}"
					                       "\n-- rewardBountyPoints: {}, currentKills: {}"
					                       "\n-- claimRewardType: {}, taskGrade: {}",
					                       index, raceId, creatureName, requiredKills, rewardExp, rewardBountyPoints,
					                       currentKills, claimRewardType, taskGrade);
				}
			}

			const uint8_t rerollTasks = msg.getU8();
			const uint8_t rerollMode = msg.getU8();
			const uint8_t taskDifficulty = msg.getU8();

			if (printLog) {
				MagentaLog log;
				log.out << std::format("\n--- rerollTasks: {}, rerollMode: {}, taskDifficulty: {}\n", rerollTasks, rerollMode,
				                       taskDifficulty);
			}

			const uint8_t bountyTalismanBonuses = 4;

			for (auto i = 0; i < bountyTalismanBonuses; ++i) {
				const uint8_t multiplier1 = msg.getU8();
				const uint8_t multiplier2 = msg.getU8();
				const uint8_t isActivedUpgrade = msg.getU8();
				const uint16_t bountyPointsToUpgrade = msg.getU16();

				if (printLog) {
					MagentaLog log;
					log.out << std::format(
					    "-- [{}] multiplier1: {}, multiplier2: {}, isActivedUpgrade: {}, bountyPointsToUpgrade: {}", i + 1,
					    multiplier1, multiplier2, isActivedUpgrade, bountyPointsToUpgrade);
				}
			}

			const uint8_t preferredListSize = msg.getU8();

			if (printLog) {
				MagentaLog log;
				log.out << std::format("\n--- preferredListSize: {} ", preferredListSize);
			}

			for (auto i = 0; i < preferredListSize; ++i) {
				const uint8_t listMode = msg.getU8();
				const uint16_t preferredMonsterRaceId = msg.getU16();
				const uint16_t unwantedMonsterRaceId = msg.getU16();

				if (printLog) {
					MagentaLog log;
					log.out << std::format("-- [{}] listMode: {}, preferredMonsterRaceId: {}, unwantedMonsterRaceId: {}", i + 1,
					                       listMode, preferredMonsterRaceId, unwantedMonsterRaceId);
				}
			}

		} else if (taskBoardType == 1) {  // 1 = weekly task

			// Tarefas de Abate

			const uint16_t anyCreatureTotalKills = msg.getU16();
			const uint16_t anyCreatureCurrentKills = msg.getU16();

			if (printLog) {
				MagentaLog log;
				log.out << std::format("--- Any Creatures: {}/{}", anyCreatureCurrentKills, anyCreatureTotalKills);
			}

			const uint8_t creatureListSize = msg.getU8();

			if (printLog) {
				MagentaLog log;
				log.out << std::format("--- creatureListSize: {} ", creatureListSize);
			}

			for (auto i = 0; i < creatureListSize; ++i) {
				const uint16_t raceId = msg.getU16();
				const uint16_t totalKills = msg.getU16();
				const uint16_t currentKills = msg.getU16();

				if (printLog) {
					auto& assetProvider = ttrace::extractor::AssetDataProvider::getInstance();
					std::string creatureName = assetProvider.hasStaticData() ? assetProvider.getMonsterNameByRaceId(raceId) : "";
					MagentaLog log;
					log.out << std::format("-- [{}] raceId: {} ({}) = {}/{} kills", i + 1, raceId,
					                       creatureName.empty() ? "unknown" : creatureName, currentKills, totalKills);
				}
			}

			const uint8_t deliveryTasksListSize = msg.getU8();

			if (printLog) {
				MagentaLog log;
				log.out << std::format("\n--- deliveryTasksListSize: {} ", deliveryTasksListSize);
			}

			auto& itemDb = ttrace::protocol::items::ItemDatabase::getInstance();

			for (auto i = 0; i < deliveryTasksListSize; ++i) {
				const uint8_t index = msg.getU8();
				const uint16_t itemId = msg.getU16();

				const uint8_t unknownU8_1 = msg.getU8();
				const uint8_t unknownU8_2 = msg.getU8();

				const uint32_t totalItems = msg.getU32();
				const uint32_t collectedItems = msg.getU32();
				const uint8_t isDelivered = msg.getU8();

				if (printLog) {
					std::string itemNameDatabase = itemDb.getItemName(itemId);

					MagentaLog log;
					log.out << std::format("\n-- [{}] itemId: {} (itemNameDatabase: '{}'), unknownU8_1: {}, unknownU8_2: {}"
					                       "\n-- totalItems: {}, collectedItems: {}, isDelivered: {}",
					                       index, itemId, itemNameDatabase, unknownU8_1, unknownU8_2, totalItems, collectedItems,
					                       isDelivered);
				}
			}

			const uint8_t killTaskMultiplier = msg.getU8();

			const uint32_t killTaskRewardExp = msg.getU32();
			const uint32_t deliveryTaskRewardExp = msg.getU32();

			if (printLog) {
				MagentaLog log;
				log.out << std::format("\n--- killTaskMultiplier: {}, killTaskRewardExp: {}, deliveryTaskRewardExp: {}",
				                       killTaskMultiplier, killTaskRewardExp, deliveryTaskRewardExp);
			}

			const uint8_t completedKillTasks = msg.getU8();
			const uint8_t completedDeliveryTasks = msg.getU8();
			const uint8_t weeklyProgressFinished = msg.getU8();

			const uint8_t weeklyProgressDifficulty = msg.getU8();

			const uint32_t timestamp = msg.getU32();

			const bool hasWeeklyTaskExpansion = msg.getBool();

			const uint32_t rewardHuntingTasksPoints = msg.getU32();
			const uint32_t rewardSoulseals = msg.getU32();

			if (printLog) {
				MagentaLog log;
				log.out << std::format("\n--- completedKillTasks: {}, completedDeliveryTasks: {}, weeklyProgressFinished: {}"
				                       "\n--- weeklyProgressDifficulty: {}, timestamp: {}"
				                       "\n--- hasWeeklyTaskExpansion: {}, rewardHuntingTasksPoints: {}, rewardSoulseals: {}",
				                       completedKillTasks, completedDeliveryTasks, weeklyProgressFinished,
				                       weeklyProgressDifficulty, timestamp, hasWeeklyTaskExpansion, rewardHuntingTasksPoints,
				                       rewardSoulseals);
			}

		} else if (taskBoardType == 2) {  // 2 = Hunt Task Shop

			const uint8_t huntingTaskShopListSize = msg.getU8();

			if (printLog) {
				MagentaLog log;
				log.out << std::format("--- huntingTaskShopListSize: {} ", huntingTaskShopListSize);
			}

			for (auto i = 0; i < huntingTaskShopListSize; ++i) {
				const uint8_t offerType =
				    msg.getU8();  // 0 = item// 2 = outfit // 1 = mount // 3 = item double // 4 = bonus promotion
				if (offerType == 4) {
					const uint16_t offerAlreadyPurchased = msg.getU16();
					const uint32_t offerValue = msg.getU32();
					const uint8_t buttonBuyMode = msg.getU8();

					if (printLog) {
						MagentaLog log;
						log.out << std::format(
						    "--- [{}] offerType: {}, offerName: 'Bonus Promotion Points', offerAlreadyPurchased: {}"
						    "\n--- offerValue: {}, buttonBuyMode: {}",
						    i + 1, offerType, offerAlreadyPurchased, offerValue, buttonBuyMode);
					}
				} else {
					const std::string offerName = msg.getString();
					const std::string offerDescription = msg.getString();
					const uint32_t looktypeOrItemId = msg.getU32();

					uint8_t addon = 0;
					std::string extraAddon;
					if (offerType == 2) {
						addon = msg.getU8();
						extraAddon = std::format("addon: {}, ", addon);
					}

					uint32_t itemId2 = 0;
					std::string extraItem;
					if (offerType == 3) {
						itemId2 = msg.getU32();
						extraItem = std::format(", itemId2: {}", itemId2);
					}

					const uint32_t offerValue = msg.getU32();
					const uint8_t buttonBuyMode = msg.getU8();

					if (printLog) {
						MagentaLog log;
						log.out << std::format(
						    "--- [{}] offerType: {}, offerName: '{}', offerDescription: '{}', looktypeOrItemId: {}{}"
						    "\n--- {}offerValue: {}, buttonBuyMode: {}",
						    i + 1, offerType, offerName, offerDescription, looktypeOrItemId, extraItem, extraAddon, offerValue,
						    buttonBuyMode);
					}
				}
			}

		} else {
			throw std::runtime_error(
			    std::format("Unknown SERVER_TASK_BOARD taskBoardType: {} (0x{:02X}) - cannot determine packet length",
			                static_cast<unsigned>(taskBoardType), taskBoardType));
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendWeaponProficiencyExperience(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t itemId = msg.getU16();
		uint32_t experience = msg.getU32();
		uint8_t UNKNOWN = msg.getU8();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- itemId: {} (itemNameDatabase: '{}'), experience: {}, UNKNOWN: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemId,
			                       itemNameDatabase, experience, UNKNOWN);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendImbuementDurations(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t itemCount = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- itemCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemCount);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		for (auto i = 0; i < itemCount; ++i) {
			const uint8_t equipSlot = msg.getU8();  // equipment slot
			uint16_t itemId = getItem(0, msg);

			const uint8_t slotsCount = msg.getU8();  // total imbuement slots on item

			if (printLog) {
				std::string itemNameDatabase = db.getItemName(itemId);

				GreenLog log;
				log.out << std::format("-- [Item {}] itemId: {} (itemNameDatabase: {}), equipSlot: {}, imbuementSlots: {}", i,
				                       itemId, itemNameDatabase, equipSlot, slotsCount);
			}

			for (auto slotIndex = 0; slotIndex < slotsCount; ++slotIndex) {
				const bool slotImbued = msg.getBool();  // 0 = empty, 1 = imbued
				if (!slotImbued) {
					if (printLog) {
						GreenLog log;
						log.out << std::format("- [Slot {}] empty", slotIndex);
					}
					continue;
				}
				const std::string imbuementName = msg.getString();
				const uint16_t iconId = msg.getU16();
				const uint32_t duration = msg.getU32();
				const uint8_t state = msg.getU8();  // 0 = paused, 1 = decaying

				if (printLog) {
					GreenLog log;
					log.out << std::format("- [Slot {}] name: '{}', iconId: {}, duration: {}s, state: {} ({})", slotIndex,
					                       imbuementName, iconId, duration, state, state == 1 ? "decaying" : "paused");
				}
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendPassiveCooldown(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t passiveId = msg.getU8();
		const uint8_t cooldownType = msg.getU8();

		if (cooldownType == 0) {
			uint32_t currentCooldown = msg.getU32();
			uint32_t maxCooldown = msg.getU32();
			uint8_t canDecay = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- passiveId: {}, cooldownType: {}"
				                       "\n--- currentCooldown: {}, maxCooldown: {}, canDecay: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), passiveId,
				                       cooldownType, currentCooldown, maxCooldown, canDecay);
			}
		} else if (cooldownType == 1) {
			uint8_t unknown1 = msg.getU8();
			uint8_t unknown2 = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- passiveId: {}, cooldownType: {}"
				                       "\n--- unknown1: {}, unknown2: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), passiveId,
				                       cooldownType, unknown1, unknown2);
			}
		} else {
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- passiveId: {}, cooldownType: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), passiveId,
				                       cooldownType);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendOpenWheel(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint32_t playerId = msg.getU32();
		const bool canOpenWheel = msg.getBool();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- playerId: {}, canOpenWheel: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), playerId,
			                       canOpenWheel);
		}

		if (!canOpenWheel) {
			return;
		}

		const uint8_t wheelOption =
		    msg.getU8();  // 0: Cannot change points / 1: Can increase and decrease points. / 2: Can increase points but cannot decrease id.
		const uint8_t vocationId = msg.getU8();

		const uint16_t wheelPoints = msg.getU16();
		const uint16_t wheelExtraPoints = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("\n--- wheelOption: {}, vocationId: {}, wheelPoints: {}, wheelExtraPoints: {}",
			                       wheelOption, vocationId, wheelPoints, wheelExtraPoints);
		}

		const uint8_t wheelSlots = 36;

		if (printLog) {
			GreenLog log;
			log.out << std::format("\n--- wheelSlots: {}", wheelSlots);
		}

		for (auto i = 0; i < wheelSlots; ++i) {
			const uint16_t pointsPerSlot = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("-- [{}] pointsPerSlot: {}", i + 1, pointsPerSlot);
			}
		}

		const uint16_t unlockedPromotionScrollsSize = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("\n--- unlockedPromotionScrollsSize: {}", unlockedPromotionScrollsSize);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		for (auto i = 0; i < unlockedPromotionScrollsSize; ++i) {
			const uint16_t itemId = msg.getU16();
			const uint8_t extraPoints = msg.getU8();

			if (printLog) {
				std::string itemNameDatabase = db.getItemName(itemId);

				GreenLog log;
				log.out << std::format("-- [{}] itemId: {} (itemNameDatabase: {}), extraPoints: {}", i + 1, itemId,
				                       itemNameDatabase, extraPoints);
			}
		}

		const uint8_t monkQuestExtraPoints = msg.getU8();
		const uint16_t extraPointsFromHuntingTaskShop = msg.getU16();

		const uint8_t activeGemsSize = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("\n--- monkQuestExtraPoints: {}, extraPointsFromHuntingTaskShop: {}, activeGemsSize: {}",
			                       monkQuestExtraPoints, extraPointsFromHuntingTaskShop, activeGemsSize);
		}

		for (auto i = 0; i < activeGemsSize; ++i) {
			const uint16_t gemIndex = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("-- [{}] gemIndex: {}", i + 1, gemIndex);
			}
		}

		const uint16_t revealedGemsSize = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("\n--- revealedGemsSize: {}", revealedGemsSize);
		}

		for (auto i = 0; i < revealedGemsSize; ++i) {
			const uint16_t gemIndex = msg.getU16();
			const bool isLocked = msg.getBool();
			const uint8_t affinity = msg.getU8();  // 0 = Green, 1 = Red, 2 = Blue, 3 = Purple
			const uint8_t quality = msg.getU8();   // 0 = Lesser, 1 = Regular, 2 = Greater
			const uint8_t basicModifier1 = msg.getU8();

			uint8_t basicModifier2 = 0;
			if (quality >= 1) {  // Regular or Greater
				basicModifier2 = msg.getU8();
			}

			uint8_t supremeModifier = 0;
			if (quality >= 2) {  // Greater
				supremeModifier = msg.getU8();
			}

			if (printLog) {
				GreenLog log;
				log.out << std::format("-- [{}] gemIndex: {}, isLocked: {}, affinity: {}, quality: {}, basicModifier1: {}, "
				                       "basicModifier2: {}, supremeModifier: {}",
				                       i + 1, gemIndex, isLocked, affinity, quality, basicModifier1, basicModifier2,
				                       supremeModifier);
			}
		}

		const uint8_t basicModsSize = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("\n--- basicModsSize: {}", basicModsSize);
		}

		for (auto i = 0; i < basicModsSize; ++i) {
			const uint8_t modPosition = msg.getU8();
			const uint8_t modGrade = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("-- [{}] modPosition: {}, modGrade: {}", i + 1, modPosition, modGrade);
			}
		}

		const uint8_t supremeModsSize = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("\n--- supremeModsSize: {}", supremeModsSize);
		}

		for (auto i = 0; i < supremeModsSize; ++i) {
			const uint8_t modPosition = msg.getU8();
			const uint8_t modGrade = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("-- [{}] modPosition: {}, modGrade: {}", i + 1, modPosition, modGrade);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendBosstiaryData(NetworkMessage& msg, bool printLog = true) {
	try {
		// Limiares de abate
		uint16_t baneProwessKills = msg.getU16();
		uint16_t baneExpertiseKills = msg.getU16();
		uint16_t baneMasteryKills = msg.getU16();

		uint16_t archfoeProwessKills = msg.getU16();
		uint16_t archfoeExpertiseKills = msg.getU16();
		uint16_t archfoeMasteryKills = msg.getU16();

		uint16_t nemesisProwessKills = msg.getU16();
		uint16_t nemesisExpertiseKills = msg.getU16();
		uint16_t nemesisMasteryKills = msg.getU16();

		// Recompensas de pontos
		uint16_t baneProwessPoints = msg.getU16();
		uint16_t baneExpertisePoints = msg.getU16();
		uint16_t baneMasteryPoints = msg.getU16();

		uint16_t archfoeProwessPoints = msg.getU16();
		uint16_t archfoeExpertisePoints = msg.getU16();
		uint16_t archfoeMasteryPoints = msg.getU16();

		uint16_t nemesisProwessPoints = msg.getU16();
		uint16_t nemesisExpertisePoints = msg.getU16();
		uint16_t nemesisMasteryPoints = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- Bane kills: prowess = {}, expertise = {}, mastery = {}"
			                       "\n--- Archfoe kills: prowess = {}, expertise = {}, mastery = {}"
			                       "\n--- Nemesis kills: prowess = {}, expertise = {}, mastery = {}"
			                       "\n--- Bane points: prowess = {}, expertise = {}, mastery = {}"
			                       "\n--- Archfoe points: prowess = {}, expertise = {}, mastery = {}"
			                       "\n--- Nemesis points: prowess = {}, expertise = {}, mastery = {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       baneProwessKills, baneExpertiseKills, baneMasteryKills, archfoeProwessKills,
			                       archfoeExpertiseKills, archfoeMasteryKills, nemesisProwessKills, nemesisExpertiseKills,
			                       nemesisMasteryKills, baneProwessPoints, baneExpertisePoints, baneMasteryPoints,
			                       archfoeProwessPoints, archfoeExpertisePoints, archfoeMasteryPoints, nemesisProwessPoints,
			                       nemesisExpertisePoints, nemesisMasteryPoints);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendBosstiarySlots(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t playerBossPoints = msg.getU32();
		uint32_t pointsNextBonus = msg.getU32();
		uint16_t currentBonus = msg.getU16();
		uint16_t nextBonus = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- playerBossPoints: {}, pointsNextBonus: {}, currentBonus: {}, nextBonus: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       playerBossPoints, pointsNextBonus, currentBonus, nextBonus);
		}

		// Slot 1 do bostiario
		uint8_t slot1Unlocked = msg.getU8();
		uint32_t bossIdSlot1 = msg.getU32();
		if (slot1Unlocked != 0 && bossIdSlot1 != 0) {
			uint8_t bossRace = msg.getU8();
			uint32_t killCount = msg.getU32();
			uint16_t lootBonus = msg.getU16();
			uint8_t killBonus = msg.getU8();
			uint8_t bossRaceRepeat = msg.getU8();
			uint32_t removePrice = msg.getU32();
			uint8_t isInactive = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- Slot 1: unlocked = {}, bossId = {}, race = {}, kills = {}, lootBonus = {}, killBonus "
				                       "= {}, raceRepeat = {}, removePrice = {}, inactive = {}",
				                       slot1Unlocked, bossIdSlot1, bossRace, killCount, lootBonus, killBonus, bossRaceRepeat,
				                       removePrice, isInactive);
			}
		} else if (printLog) {
			GreenLog log;
			log.out << std::format("- Slot 1: unlocked = {}, bossId = {}", slot1Unlocked, bossIdSlot1);
		}

		// Slot 2 do bostiario
		uint8_t slot2Unlocked = msg.getU8();
		uint32_t bossIdSlot2 = msg.getU32();
		if (slot2Unlocked != 0 && bossIdSlot2 != 0) {
			uint8_t bossRace = msg.getU8();
			uint32_t killCount = msg.getU32();
			uint16_t lootBonus = msg.getU16();
			uint8_t killBonus = msg.getU8();
			uint8_t bossRaceRepeat = msg.getU8();
			uint32_t removePrice = msg.getU32();
			uint8_t isInactive = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- Slot 2: unlocked = {}, bossId = {}, race = {}, kills = {}, lootBonus = {}, killBonus "
				                       "= {}, raceRepeat = {}, removePrice = {}, inactive = {}",
				                       slot2Unlocked, bossIdSlot2, bossRace, killCount, lootBonus, killBonus, bossRaceRepeat,
				                       removePrice, isInactive);
			}
		} else if (printLog) {
			GreenLog log;
			log.out << std::format("- Slot 2: unlocked = {}, bossId = {}", slot2Unlocked, bossIdSlot2);
		}

		// Slot do boss de hoje (impulsionado)
		uint8_t todaySlotUnlocked = msg.getU8();
		uint32_t boostedBossId = msg.getU32();
		if (todaySlotUnlocked != 0 && boostedBossId != 0) {
			uint8_t bossRace = msg.getU8();
			uint32_t killCount = msg.getU32();
			uint16_t lootBonus = msg.getU16();
			uint8_t killBonus = msg.getU8();
			uint8_t bossRaceRepeat = msg.getU8();
			uint32_t removePrice = msg.getU32();
			uint8_t isInactive = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- Boosted Slot: unlocked = {}, bossId = {}, race = {}, kills = {}, lootBonus = {}, "
				                       "killBonus = {}, raceRepeat = {}, removePrice = {}, inactive = {}",
				                       todaySlotUnlocked, boostedBossId, bossRace, killCount, lootBonus, killBonus,
				                       bossRaceRepeat, removePrice, isInactive);
			}
		} else if (printLog) {
			GreenLog log;
			log.out << std::format("- Boosted Slot: unlocked = {}, bossId = {}", todaySlotUnlocked, boostedBossId);
		}

		// Lista de bosses disponiveis
		uint8_t hasBossesList = msg.getU8();
		if (hasBossesList != 0) {
			uint16_t bossCount = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- availableBosses: {}", bossCount);
			}

			for (int i = 0; i < bossCount; ++i) {
				uint32_t bossId = msg.getU32();
				uint8_t bossRace = msg.getU8();

				if (printLog) {
					GreenLog log;
					log.out << std::format("- Boss [{}]: id = {}, race = {}", i + 1, bossId, bossRace);
				}
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendClientCheck(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint32_t size = msg.getU32();
		for (uint32_t i = 0; i < size; ++i) {
			msg.getU8();
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- size: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), size);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_MAP_DESCRIPTION // 0x64 // 100 // REVISION 1511
// [SYNC] extractGetMapDescription
void serverSendMapDescription(NetworkMessage& msg, bool printLog = true) {
	try {
		g_centralPosition = msg.getPosition();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- pos: ({}, {}, {})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       g_centralPosition.x, g_centralPosition.y, g_centralPosition.z);
		}

		getMapDescription(g_centralPosition.x - MAP_RANGE_LEFT, g_centralPosition.y - MAP_RANGE_TOP, g_centralPosition.z,
		                  MAP_WIDTH, MAP_HEIGHT, msg);

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// [SYNC] extractGetMapMoveNorth
void serverSendMapMoveNorth(NetworkMessage& msg, bool printLog = true) {
	try {
		--g_centralPosition.y;

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- pos: ({}, {}, {}) [from central position]",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       g_centralPosition.x, g_centralPosition.y, g_centralPosition.z);
		}

		getMapDescription(g_centralPosition.x - MAP_RANGE_LEFT, g_centralPosition.y - MAP_RANGE_TOP, g_centralPosition.z,
		                  MAP_WIDTH, 1, msg);

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// [SYNC] extractGetMapMoveEast
void serverSendMapMoveEast(NetworkMessage& msg, bool printLog = true) {
	try {
		++g_centralPosition.x;

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- pos: ({}, {}, {}) [from central position]",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       g_centralPosition.x, g_centralPosition.y, g_centralPosition.z);
		}

		getMapDescription(g_centralPosition.x + MAP_RANGE_RIGHT, g_centralPosition.y - MAP_RANGE_TOP, g_centralPosition.z,
		                  1, MAP_HEIGHT, msg);

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// [SYNC] extractGetMapMoveSouth
void serverSendMapMoveSouth(NetworkMessage& msg, bool printLog = true) {
	try {
		++g_centralPosition.y;

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- pos: ({}, {}, {}) [from central position]",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       g_centralPosition.x, g_centralPosition.y, g_centralPosition.z);
		}

		getMapDescription(g_centralPosition.x - MAP_RANGE_LEFT, g_centralPosition.y + MAP_RANGE_BOTTOM, g_centralPosition.z,
		                  MAP_WIDTH, 1, msg);

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// [SYNC] extractGetMapMoveWest
void serverSendMapMoveWest(NetworkMessage& msg, bool printLog = true) {
	try {
		--g_centralPosition.x;

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- pos: ({}, {}, {}) [from central position]",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       g_centralPosition.x, g_centralPosition.y, g_centralPosition.z);
		}

		getMapDescription(g_centralPosition.x - MAP_RANGE_LEFT, g_centralPosition.y - MAP_RANGE_TOP, g_centralPosition.z, 1,
		                  MAP_HEIGHT, msg);

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendUpdateTile(NetworkMessage& msg, bool printLog = true) {
	try {
		Position position = msg.getPosition();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- position: ({}, {}, {})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), position.x,
			                       position.y, position.z);
		}

		getTileDescription(msg, position);

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_TILE_ADD_THING // 0x6A // 106 // REVISADO VERSION 1511
// [SYNC] extractGetTileAddThing
void serverSendileAddThing(NetworkMessage& msg, bool printLog = true) {
	try {
		Position pos = msg.getPosition();
		uint8_t stackPos = msg.getU8();

		uint16_t thingId = getThing(msg);

		// g_map.addThing

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- pos: ({}, {}, {}), stackPos: {}, thingId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), pos.x, pos.y,
			                       pos.z, stackPos, thingId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_TILE_UPDATE_THING // 0x6B // 107 // REVISADO VERSION 1511
// [SYNC] extractGetTileUpdateThing
void serverSendTileUpdateThing(NetworkMessage& msg, bool printLog = true) {
	try {
		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
			                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

		uint16_t x = msg.getU16();
		if (x != 0xFFFF) {
			Position position{};
			position.x = x;
			position.y = msg.getU16();
			position.z = msg.getU8();
			uint8_t stackPos = msg.getU8();

			// g_map.getThing

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- pos: ({}, {}, {}), stack: {}", position.x, position.y, position.z, stackPos);
			}

		} else {
			uint32_t creatureId = msg.getU32();

			// g_map.getCreatureById

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- creatureId: {}", creatureId);
			}
		}

		getThing(msg);

		// g_map.removeThing(thing)
		// g_map.addThing

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_TILE_REMOVE_THING // 0x6C // 108 // REVISADO VERSION 1511
// [SYNC] extractGetTileRemoveThing
void serverSendTileRemoveThing(NetworkMessage& msg, bool printLog = true) {
	try {
		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
			                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

		uint16_t x = msg.getU16();
		if (x != 0xFFFF) {
			Position position{};
			position.x = x;
			position.y = msg.getU16();
			position.z = msg.getU8();
			uint8_t stackPos = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- pos: ({}, {}, {}), stack: {}", position.x, position.y, position.z, stackPos);
			}

		} else {
			uint32_t creatureId = msg.getU32();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- creatureId: {}", creatureId);
			}
		}

		// g_map.removeThing

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_MOVE_CREATURE // 0x6D // 109 // REVISADO VERSION 1511
// [SYNC] extractServerSendMoveCreature
void serverSendMoveCreature(NetworkMessage& msg, bool printLog = true) {
	try {
		if (printLog) {
			GreenLog log1;
			log1.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
			                        static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

		uint16_t x = msg.getU16();
		if (x != 0xFFFF) {
			Position position{};
			position.x = x;
			position.y = msg.getU16();
			position.z = msg.getU8();
			uint8_t stackPos = msg.getU8();

			if (printLog) {
				GreenLog log2;
				log2.out << std::format("--- pos: ({}, {}, {}), stack: {}", position.x, position.y, position.z, stackPos);
			}

		} else {
			uint32_t creatureId = msg.getU32();

			if (printLog) {
				GreenLog log3;
				log3.out << std::format("--- creatureId: {}", creatureId);
			}
		}

		const Position newPos = msg.getPosition();

		if (printLog) {
			GreenLog log4;
			log4.out << std::format("--- newPos: ({}, {}, {})", newPos.x, newPos.y, newPos.z);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_OPEN_CONTAINER // 0x6E // 110
// Referencia: otclient/src/client/protocolgameparse.cpp:1522 (parseOpenContainer)
// Feature gates:
//   >= 1281                    showSearchIcon U8
//   GameContainerPagination    >= 984   (4 fields: unlocked/hasPages/size/firstIndex)
//   GameContainerFilter        >= 1321  (category + loop de categoriesSize)
//   >= 1340                    isMoveable + isHolding
void serverSendOpenContainer(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		const uint8_t containerId = msg.getU8();
		getItem(0, msg);

		const std::string name = msg.getString();
		const uint8_t capacity = msg.getU8();
		const bool hasParent = msg.getBool();

		bool showSearchIcon = false;
		if (protocolVersion >= 1281) {
			showSearchIcon = msg.getBool();
		}

		// Feature GameContainerPagination >= 984
		bool isUnlocked = true;
		bool hasPages = false;
		uint16_t containerSize = 0;
		uint16_t firstIndex = 0;
		if (protocolVersion >= 984) {
			isUnlocked = msg.getBool();
			hasPages = msg.getBool();
			containerSize = msg.getU16();
			firstIndex = msg.getU16();
		}

		const uint8_t itemCount = msg.getU8();
		for (auto i = 0; i < itemCount; ++i) {
			getItem(0, msg);
		}

		// Feature GameContainerFilter >= 1321
		uint8_t activeCategory = 0;
		uint8_t categoriesSize = 0;
		if (protocolVersion >= 1321) {
			activeCategory = msg.getU8();
			categoriesSize = msg.getU8();
			for (auto i = 0; i < categoriesSize; ++i) {
				const uint8_t categoryId = msg.getU8();
				const std::string categoryName = msg.getString();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    [Filter {}] categoryId: {}, name: '{}'", i, categoryId, categoryName);
				}
			}
		}

		std::optional<uint8_t> isMoveable;
		std::optional<uint8_t> isHolding;
		if (protocolVersion >= 1340) {
			isMoveable = msg.getU8();
			isHolding = msg.getU8();
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- containerId: {}, name: '{}', capacity: {}, parent: {}, searchIcon: {}"
			                       "\n--- unlocked: {}, pages: {}, size: {}, firstIndex: {}, items: {}"
			                       "\n--- activeCategory: {}, filterCategories: {}, moveable: {}, holding: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), containerId,
			                       name, capacity, hasParent, showSearchIcon, isUnlocked, hasPages, containerSize, firstIndex,
			                       itemCount, activeCategory, categoriesSize,
			                       isMoveable.has_value() ? std::to_string(*isMoveable) : "n/a",
			                       isHolding.has_value() ? std::to_string(*isHolding) : "n/a");
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCloseContainer(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t containerId = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- containerId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), containerId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCreateContainer(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t containerId = msg.getU8();
		uint16_t slot = msg.getU16();

		uint16_t itemId = getItem(0, msg);

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- containerId: {}, slot: {}, itemId: {} (itemNameDatabase: '{}')",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), containerId,
			                       slot, itemId, itemNameDatabase);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendChangeInContainer(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t containerId = msg.getU8();
		uint16_t slot = msg.getU16();

		uint16_t itemId = getItem(0, msg);

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- containerId: {}, slot: {}, itemId: {} (itemNameDatabase: '{}')",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), containerId,
			                       slot, itemId, itemNameDatabase);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendDeleteInContainer(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t containerId = msg.getU8();
		const uint16_t slot = msg.getU16();

		const uint16_t itemId = msg.getU16();
		if (itemId != 0) {
			getItem(itemId, msg);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n---cid: {}, slot: {}, itemId: {} (itemNameDatabase: '{}')",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), containerId,
			                       slot, itemId, itemNameDatabase);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_BOSSTIARY_INFO // 0x73 // 115
// Referencia: otclient/src/client/protocolgameparse.cpp:1615 (parseBosstiaryInfo)
// Feature gates:
//   GameBosstiary                >= 1290  (opcode so e recebido neste range)
//   GameBosstiaryTracker         >= 1320  (isTracked U8 final por boss)
void serverSendBosstiaryInfo(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		const uint16_t bossCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- bossCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), bossCount);
		}

		for (int i = 0; i < bossCount; ++i) {
			const uint32_t raceId = msg.getU32();     // boss race id
			const uint8_t category = msg.getU8();     // BosstiaryRarity (Bane/Archfoe/Nemesis)
			const uint32_t killCount = msg.getU32();  // player kill count
			const uint8_t reserved = msg.getU8();     // reserved (always 0)
			uint8_t isTracked = 0;
			if (protocolVersion >= 1320) {
				isTracked = msg.getU8();  // 1 = on boss tracker (GameBosstiaryTracker)
			}

			if (printLog) {
				GreenLog log;
				log.out << std::format("\n  [Boss {}] raceId: {}, category: {}, kills: {}, reserved: {}, tracked: {}", i,
				                       raceId, category, killCount, reserved, isTracked);
			}
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_SCREENSHOT_AND_BANNER // 0x75 // 117
void serverSendScreenshotAndBanner(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t screenshotAndBannerType = msg.getU8();

		const auto opt = magic_enum::enum_cast<ScreenshotAndBannerTypes>(screenshotAndBannerType);
		const std::string_view screenShotAndBannerName = opt ? magic_enum::enum_name(*opt)
		                                                     : "SCREENSHOT_AND_BANNER_TYPE_UNKNOWN";

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- screenshotAndBannerType: {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       screenshotAndBannerType, screenShotAndBannerName);
		}

		if (screenshotAndBannerType == ScreenshotAndBannerTypes::SCREENSHOT_AND_BANNER_TYPE_BANNER_INFO) {
			const uint8_t optionBanner = msg.getU8();

			const auto opt2 = magic_enum::enum_cast<BannerTypes>(optionBanner);
			if (opt2) {
				const std::string_view bannerName = magic_enum::enum_name(*opt2);

				if (printLog) {
					GreenLog log;
					log.out << std::format("--- optionBanner: {} ({})", optionBanner, bannerName);
				}
			} else {
				if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
					YellowLog log;
					log.out << std::format("--- optionBanner: {} (BANNER_TYPE_UNKNOWN)", optionBanner);
				}
			}

		} else if (screenshotAndBannerType == ScreenshotAndBannerTypes::SCREENSHOT_AND_BANNER_TYPE_ACHIEVEMENT) {
			const std::string achievementName = msg.getString();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- achievementName: {}", achievementName);
			}

		} else if (screenshotAndBannerType == ScreenshotAndBannerTypes::SCREENSHOT_AND_BANNER_TYPE_TITLE) {
			const std::string tittleName = msg.getString();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- tittleName: {}", tittleName);
			}

		} else if (screenshotAndBannerType == ScreenshotAndBannerTypes::SCREENSHOT_AND_BANNER_TYPE_COSMETIC) {
			const uint16_t lookType = msg.getU16();
			const std::string cosmeticName = msg.getString();
			const uint8_t cosmeticType = msg.getU8();

			if (printLog) {
				std::string typeName = "unknown";
				if (cosmeticType == 0) {
					typeName = "outfit";
				} else if (cosmeticType == 1) {
					typeName = "addon 1";
				} else if (cosmeticType == 2) {
					typeName = "addon 2";
				} else if (cosmeticType == 3) {
					typeName = "addon 2";
				}

				GreenLog log;
				log.out << std::format("--- lookType: {}, typeName: {}, cosmeticName: {}", lookType, typeName, cosmeticName);
			}

		} else if (screenshotAndBannerType == ScreenshotAndBannerTypes::SCREENSHOT_AND_BANNER_TYPE_LEVEL) {
			const uint16_t levelUp = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- levelUp: {}", levelUp);
			}

		} else if (screenshotAndBannerType == ScreenshotAndBannerTypes::SCREENSHOT_AND_BANNER_TYPE_SKILL) {
			const uint8_t skillType = msg.getU8();
			const uint16_t skillValue = msg.getU16();

			/*
			screenshotAndBannerType == 5, skillType 9 (new bosstiary) e skillValue U16
			screenshotAndBannerType == 5, skillType 10 (new bosstiary) e skillValue U16
			*/

			const auto opt2 = magic_enum::enum_cast<BannerSkillsEnums>(skillType);
			if (opt2) {
				const std::string_view bannerName = magic_enum::enum_name(*opt2);

				if (printLog) {
					GreenLog log;
					log.out << std::format("--- skillType: {} ({}), skillValue: {}", skillType, bannerName, skillValue);
				}
			} else {
				if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
					YellowLog log;
					log.out << std::format("--- skillType: {} (BANNER_SKILL_UNKNOWN), skillValue: {}", skillType, skillValue);
				}
			}

		} else if (screenshotAndBannerType == ScreenshotAndBannerTypes::SCREENSHOT_AND_BANNER_TYPE_BESTIARY_PROGRESS ||
		           screenshotAndBannerType == ScreenshotAndBannerTypes::SCREENSHOT_AND_BANNER_TYPE_BOSSTIARY_PROGRESS) {
			const uint16_t raceId = msg.getU16();
			const uint8_t progressLevel = msg.getU8();

			if (printLog) {
				std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);
				GreenLog log;
				log.out << std::format("--- raceId: {} ({}), progressLevel: {}", raceId, creatureName, progressLevel);
			}

		} else if (screenshotAndBannerType == ScreenshotAndBannerTypes::SCREENSHOT_AND_BANNER_TYPE_QUEST) {
			const std::string questName = msg.getString();
			const bool isCompleted = msg.getBool();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- questName: {}, isCompleted: {}", questName, isCompleted ? "yes" : "no");
			}

		} else if (screenshotAndBannerType == ScreenshotAndBannerTypes::SCREENSHOT_AND_BANNER_TYPE_PROFICIENCY) {
			const uint16_t itemId = msg.getU16();
			const std::string proficiencyMessage = msg.getString();

			if (printLog) {
				auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
				std::string itemNameDatabase = db.getItemName(itemId);

				GreenLog log;
				log.out << std::format("--- itemId: {} (itemNameDatabase: '{}'), proficiencyMessage: {}", itemId,
				                       itemNameDatabase, proficiencyMessage);
			}

		} else if (screenshotAndBannerType == 11) {
			// SCREENSHOT_AND_BANNER_TYPE_FINISH_BOUNTY_TASK = 11
			// Estrutura: u16 raceId
			// Adicao customizada (nao esta no enum oficial do canary que vai ate 10).
			const uint16_t raceId = msg.getU16();

			if (printLog) {
				std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);
				GreenLog log;
				log.out << std::format("--- [finishBountyTask] raceId: {} ({})", raceId, creatureName);
			}

		} else {
			// Subtipo desconhecido: nao podemos seguir parseando porque nao sabemos
			// quantos bytes este subtipo consome. Lancar excecao para que logException
			// dump o byte analysis com historico e o caller pule a mensagem inteira
			// (em vez de gerar pseudo-pacotes em cascata).
			throw std::runtime_error(std::format("Unknown SERVER_SCREENSHOT_AND_BANNER screenshotAndBannerType: {} "
			                                     "(0x{:02X}) - cannot determine packet length",
			                                     static_cast<unsigned>(screenshotAndBannerType), screenshotAndBannerType));
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendItemInspection(NetworkMessage& msg, bool printLog = true) {
	try {
		bool isPlayer = msg.getBool();  // true == player // false == item
		uint8_t type = msg.getU8();     // 	1 == INSPECT_CYCLOPEDIA // 2 == INSPECT_PROFICIENCY // 0 == OTHERS
		uint32_t creatureId = msg.getU32();

		uint8_t inventoryItems = msg.getU8();  // item == 1

		std::string itemName = msg.getString();
		uint16_t itemId = getItem(0, msg);

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- isPlayer: {}, type: {}, creatureId: {}, inventoryItems: {}, itemName: '{}', "
			                       "itemId: {} (itemNameDatabase: '{}')",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       isPlayer ? "yes" : "no, isItem", type, creatureId, inventoryItems, itemName, itemId,
			                       itemNameDatabase);
		}

		uint8_t imbuimentSlots = msg.getU8();  // nao tem no canary

		for (auto i = 0; i < imbuimentSlots; ++i) {  // nao tem no canary
			uint16_t imbuimentId = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- [{}] imbuimentId: {}", i + 1, imbuimentId);
			}
		}

		uint8_t descriptionCount = msg.getU8();

		for (auto i = 0; i < descriptionCount; ++i) {
			std::string descriptionKey = msg.getString();
			std::string descriptionValue = msg.getString();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- [{}] descriptionKey: '{}', descriptionValue: '{}'", i + 1, descriptionKey,
				                       descriptionValue);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_INSPECTION_STATE // 0x77 // 119
// Legacy (holybaiak-calmera) — sendPlayerInspectionState:
//   addByte(0x77)
//   add<uint32_t> target->getID()
//   addByte(inspectionFlag)      -- ASK_AND_INVITE / ALLOW / DISMISS_ALL / etc
// Nao existe no Canary moderno (foi removido). Enviado quando o alvo muda o tipo de permissao de inspecao.
void serverSendInspectionState(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint32_t targetId = msg.getU32();
		const uint8_t inspectionFlag = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- targetId: {} inspectionFlag: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), targetId,
			                       inspectionFlag);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendInventorySet(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t slot = msg.getU8();
		uint16_t itemId = getItem(0, msg, false);

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- slot: {}, itemId: (itemNameDatabase: {})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), slot,
			                       itemNameDatabase);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendInventoryDelete(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t slot = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- slot: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), slot);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_OPEN_NPC_TRADE // 0x7A // 122
// Referencia: otclient/src/client/protocolgameparse.cpp:1674 (parseOpenNpcTrade)
// Feature gates:
//   GameNameOnNpcTrade >= 910  (npcName string)
//   >= 1281            currency U16 + currencyName string
//   listCount: U16 se >= 900 senao U8
void serverSendOpenNpcTrade(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		std::string npcName;
		if (protocolVersion >= 910) {  // GameNameOnNpcTrade
			npcName = msg.getString();
		}

		uint16_t currency = 0;
		std::string currencyName;
		if (protocolVersion >= 1281) {
			currency = msg.getU16();
			currencyName = msg.getString();
		}

		uint16_t itemCount = (protocolVersion >= 900) ? msg.getU16() : msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- npc: '{}', currency: {} ({}), items: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), npcName,
			                       currency, currencyName, itemCount);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		for (int i = 0; i < itemCount; ++i) {
			uint16_t itemId = msg.getU16();
			uint8_t count = msg.getU8();  // count (for stackable items) or tier (for classified items)
			std::string itemName = msg.getString();
			uint32_t weight = msg.getU32();
			uint32_t buyPrice = msg.getU32();
			uint32_t sellPrice = msg.getU32();

			if (printLog) {
				std::string itemNameDatabase = db.getItemName(itemId);

				GreenLog log;
				log.out << std::format("- [{}]: itemId = {} (itemNameDatabase: '{}'), count = {}, itemName = '{}', weight = "
				                       "{}, buyPrice = {}, sellPrice = {}",
				                       i + 1, itemId, itemNameDatabase, count, itemName, weight, buyPrice, sellPrice);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_PLAYER_GOODS // 0x7B // 123
// Referencia: otclient/src/client/protocolgameparse.cpp:1706 (parsePlayerGoods)
// Feature gates:
//   < 1281                        money U64 (GameDoublePlayerGoodsMoney >=972) ou U32
//   (em >= 1281 nao ha campo money — usa resource balance)
//   itemsListSize: U16 em >= 1334, senao U8
//   itemAmount: U16 em GameDoubleShopSellAmount (>= 1290), senao U8
void serverSendPlayerGoods(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		uint64_t money = 0;
		if (protocolVersion < 1281) {
			if (protocolVersion >= 972) {  // GameDoublePlayerGoodsMoney
				money = msg.getU64();
			} else {
				money = msg.getU32();
			}
		}
		// >= 1281: money vem via SERVER_RESOURCE_BALANCE

		const uint16_t itemCount = (protocolVersion >= 1334) ? msg.getU16() : msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- money: {}, items: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), money,
			                       itemCount);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		for (auto i = 0; i < itemCount; ++i) {
			uint16_t itemId = msg.getU16();
			// GameDoubleShopSellAmount >= 1290
			uint16_t itemAmount = (protocolVersion >= 1290) ? msg.getU16() : msg.getU8();

			if (printLog) {
				std::string itemNameDatabase = db.getItemName(itemId);

				GreenLog log;
				log.out << std::format("- [{}] itemId = {} (itemNameDatabase: '{}'), itemAmount = {}", i + 1, itemId,
				                       itemNameDatabase, itemAmount);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCloseNpcTrade(NetworkMessage& msg, bool printLog = true) {
	try {
		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
			                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendOwnTrade(NetworkMessage& msg, bool printLog = true) {
	try {
		std::string name = msg.getString();
		uint8_t itemCount = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- name: '{}', items: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), name,
			                       itemCount);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		for (int i = 0; i < itemCount; ++i) {
			const uint16_t itemId = getItem(0, msg);

			std::string itemNameDatabase = db.getItemName(itemId);

			if (printLog) {
				GreenLog log;
				log.out << std::format("- [{}] itemId: {} (itemNameDatabase: '{}')", i + 1, itemId, itemNameDatabase);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCounterTrade(NetworkMessage& msg, bool printLog = true) {
	try {
		std::string name = msg.getString();
		uint8_t itemCount = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- name: '{}', items: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), name,
			                       itemCount);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		for (int i = 0; i < itemCount; ++i) {
			const uint16_t itemId = getItem(0, msg);

			if (printLog) {
				std::string itemNameDatabase = db.getItemName(itemId);

				GreenLog log;
				log.out << std::format("- [{}] itemId: {} (itemNameDatabase: '{}')", i + 1, itemId, itemNameDatabase);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCloseTrade(NetworkMessage& msg, bool printLog = true) {
	try {
		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
			                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendWorldLight(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t level = msg.getU8();
		uint8_t color = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- level: {}, color: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), level,
			                       color);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_MAGIC_EFFECT // 0x83 // 131 //
void serverSendMagicEffect(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		Position pos = msg.getPosition();

		// Constantes de efeito magico (de canary server_definitions.hpp)
		constexpr uint8_t MAGIC_EFFECTS_END_LOOP = 0;
		constexpr uint8_t MAGIC_EFFECTS_DELTA = 1;
		constexpr uint8_t MAGIC_EFFECTS_DELAY = 2;
		constexpr uint8_t MAGIC_EFFECTS_CREATE_EFFECT = 3;
		constexpr uint8_t MAGIC_EFFECTS_CREATE_DISTANCEEFFECT = 4;
		constexpr uint8_t MAGIC_EFFECTS_CREATE_DISTANCEEFFECT_REVERSED = 5;
		constexpr uint8_t MAGIC_EFFECTS_CREATE_SOUND_MAIN_EFFECT = 6;
		constexpr uint8_t MAGIC_EFFECTS_CREATE_SOUND_SECONDARY_EFFECT = 7;

		// Obtem IDs maximos de efeitos e misseis das appearances para validacao
		// Nota: IDs nao sao sequenciais, entao usamos getMaxEffectId() ao inves de getEffectCount()
		const auto& itemDb = ttrace::protocol::items::ItemDatabase::getInstance();
		const uint32_t maxEffectId = itemDb.getMaxEffectId();
		const uint32_t maxMissileId = itemDb.getMaxMissileId();

		std::string effectLog;

		while (true) {
			uint8_t effectType = msg.getU8();

			if (effectType == MAGIC_EFFECTS_END_LOOP) {
				effectLog += "\n--- END_LOOP";
				break;

			} else if (effectType == MAGIC_EFFECTS_DELTA) {
				uint8_t delta = msg.getU8();

				effectLog += "\n--- Delta(" + std::to_string(delta) + ")";
			} else if (effectType == MAGIC_EFFECTS_DELAY) {
				uint16_t delay = msg.getU16();

				effectLog += "\n--- Delay(" + std::to_string(delay) + ")";
			} else if (effectType == MAGIC_EFFECTS_CREATE_EFFECT) {
				uint16_t effectId = msg.getU16();

				// Valida effectId contra o limite das appearances
				if (maxEffectId > 0 && effectId > maxEffectId) {
					if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
						YellowLog log;
						log.out << std::format("[SERVER][{}] Invalid effectId {} (max: {}), stopping parse", msg.getOpcodeName(),
						                       effectId, maxEffectId);
					}
					break;
				}

				effectLog += "\n--- MagicEffect(id=" + std::to_string(effectId);

				if (protocolVersion >= 1520) {
					uint8_t actor = msg.getU8();

					std::string spectator = "UNKNOWN";
					if (actor == 0) {
						spectator = "GLOBAL";
					} else if (actor == 1) {
						spectator = "OWN";
					} else if (actor == 2) {
						spectator = "OTHERS";
					} else if (actor == 3) {
						spectator = "CREATURES";
					}

					effectLog += std::format(", spectator = {} (actor = {})", spectator, actor);
				}

				effectLog += ")";

			} else if (effectType == MAGIC_EFFECTS_CREATE_DISTANCEEFFECT) {
				uint16_t effectId = msg.getU16();

				// Valida effectId de missil contra o limite das appearances
				if (maxMissileId > 0 && effectId > maxMissileId) {
					if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
						YellowLog log;
						log.out << std::format("[SERVER][{}] Invalid missile effectId {} (max: {}), stopping parse",
						                       msg.getOpcodeName(), effectId, maxMissileId);
					}
					break;
				}

				int8_t deltaX = static_cast<int8_t>(msg.getU8());
				int8_t deltaY = static_cast<int8_t>(msg.getU8());

				// Calcula posicao de destino
				Position toPos;
				toPos.x = pos.x + deltaX;
				toPos.y = pos.y + deltaY;
				toPos.z = pos.z;

				effectLog += "\n--- DistanceEffect(id=" + std::to_string(effectId) + ", to=(" + std::to_string(toPos.x) + "," +
				             std::to_string(toPos.y) + "," + std::to_string(toPos.z) + ")";

				if (protocolVersion >= 1520) {
					uint8_t actor = msg.getU8();

					std::string spectator = "UNKNOWN";
					if (actor == 0) {
						spectator = "GLOBAL";
					} else if (actor == 1) {
						spectator = "OWN";
					} else if (actor == 2) {
						spectator = "OTHERS";
					} else if (actor == 3) {
						spectator = "CREATURES";
					}

					effectLog += std::format(", spectator = {} (actor = {})", spectator, actor);
				}

				effectLog += ")";
			} else if (effectType == MAGIC_EFFECTS_CREATE_DISTANCEEFFECT_REVERSED) {
				uint16_t effectId = msg.getU16();

				// Valida effectId de missil contra o limite das appearances
				if (maxMissileId > 0 && effectId > maxMissileId) {
					if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
						YellowLog log;
						log.out << std::format("[SERVER][{}] Invalid missile effectId {} (max: {}), stopping parse",
						                       msg.getOpcodeName(), effectId, maxMissileId);
					}
					break;
				}

				int8_t deltaX = static_cast<int8_t>(msg.getU8());
				int8_t deltaY = static_cast<int8_t>(msg.getU8());

				// Calcula posicao de destino
				Position toPos;
				toPos.x = pos.x + deltaX;
				toPos.y = pos.y + deltaY;
				toPos.z = pos.z;

				effectLog += "\n--- DistanceEffectReversed(id=" + std::to_string(effectId) + ", to=(" +
				             std::to_string(toPos.x) + "," + std::to_string(toPos.y) + "," + std::to_string(toPos.z) + ")";

				if (protocolVersion >= 1520) {
					uint8_t actor = msg.getU8();

					std::string spectator = "UNKNOWN";
					if (actor == 0) {
						spectator = "GLOBAL";
					} else if (actor == 1) {
						spectator = "OWN";
					} else if (actor == 2) {
						spectator = "OTHERS";
					} else if (actor == 3) {
						spectator = "CREATURES";
					}

					effectLog += std::format(", spectator = {} (actor = {})", spectator, actor);
				}

				effectLog += ")";
			} else if (effectType == MAGIC_EFFECTS_CREATE_SOUND_MAIN_EFFECT) {
				uint8_t soundSourceType = msg.getU8();

				std::string spectator = "UNKNOWN";
				if (soundSourceType == 0) {
					spectator = "GLOBAL";
				} else if (soundSourceType == 1) {
					spectator = "OWN";
				} else if (soundSourceType == 2) {
					spectator = "OTHERS";
				} else if (soundSourceType == 3) {
					spectator = "CREATURES";
				}

				uint16_t soundId = msg.getU16();
				effectLog += "\n--- SoundEffect(spectator = " + spectator + " (actor = " + std::to_string(soundSourceType) +
				             "), id=" + std::to_string(soundId) + ")";

			} else if (effectType == MAGIC_EFFECTS_CREATE_SOUND_SECONDARY_EFFECT) {
				uint8_t soundSecondaryEffectCount = msg.getU8();

				for (int i = 0; i < soundSecondaryEffectCount; ++i) {
					uint8_t soundSourceType = msg.getU8();

					std::string spectator = "UNKNOWN";
					if (soundSourceType == 0) {
						spectator = "GLOBAL";
					} else if (soundSourceType == 1) {
						spectator = "OWN";
					} else if (soundSourceType == 2) {
						spectator = "OTHERS";
					} else if (soundSourceType == 3) {
						spectator = "CREATURES";
					}

					uint16_t soundId = msg.getU16();
					effectLog += "\n--- SecondarySoundEffect(count=" + std::to_string(soundSecondaryEffectCount) +
					             ", spectator = " + spectator + " (actor = " + std::to_string(soundSourceType) +
					             "), id=" + std::to_string(soundId) + ")";
				}

			} else {
				if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
					YellowLog log;
					log.out << std::format("[SERVER][{}] Unknown effect type: 0x{:02X}", msg.getOpcodeName(), effectType);
				}
				break;
			}
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- pos: ({},{},{}), effects: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), pos.x, pos.y,
			                       pos.z, effectLog.empty() ? "none" : effectLog);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendAnimatedText(NetworkMessage& msg, bool printLog = true) {
	try {
		Position pos = msg.getPosition();
		uint8_t color = msg.getU8();
		std::string text = msg.getString();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- pos: ({},{},{}), color: {}, text: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), pos.x, pos.y,
			                       pos.z, color, text);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_START_AND_STOP_MUSIC // 0x85 // 133 // REVISION 1511
void serverSendStartAndStopMusic(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t isAnthem = msg.getBool();
		if (isAnthem) {
			msg.getU16();  // zerado na musica inicial
			{
				if (printLog) {
					GreenLog log;
					log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
					                       "\n--- Start Music!",
					                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
				}
			}
		} else {
			uint16_t musicId = msg.getU16();
			{
				if (printLog) {
					GreenLog log;
					log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
					                       "\n--- Stop Music ID: {}",
					                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), musicId);
				}
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_FORGING_DATA // 0x86 // 134 // REVISION 1511
void serverSendForgingData(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t classifications = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- Classifications: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       classifications);
		}

		for (int i = 0; i < classifications; ++i) {
			uint8_t id = msg.getU8();
			uint8_t tiers = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("-- [classification: {}] id: {}, tiers: {}", i + 1, id, tiers);
			}

			for (int x = 0; x < tiers; ++x) {
				uint8_t tier = msg.getU8();
				uint64_t regularPrice = msg.getU64();

				if (printLog) {
					GreenLog log;
					log.out << std::format("- [tiers: {}] tier: {}, regularPrice: {}", x + 1, tier, regularPrice);
				}
			}
		}

		uint8_t tierCorePrices = msg.getU8();
		for (int i = 0; i < tierCorePrices; ++i) {
			uint8_t tier = msg.getU8();
			uint8_t cores = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("-- [tierCorePrices: {}] tier: {}, tiers: {}", i + 1, tier, cores);
			}
		}

		uint8_t convergenceFusionPrices = msg.getU8();
		for (int i = 0; i < convergenceFusionPrices; ++i) {
			uint8_t tier = msg.getU8();
			uint64_t price = msg.getU64();

			if (printLog) {
				GreenLog log;
				log.out << std::format("-- [convergenceFusionPrices: {}] tier: {}, price: {}", i + 1, tier, price);
			}
		}

		uint8_t convergenceTransferPrices = msg.getU8();
		for (int i = 0; i < convergenceTransferPrices; ++i) {
			uint8_t tier = msg.getU8();
			uint64_t price = msg.getU64();

			if (printLog) {
				GreenLog log;
				log.out << std::format("-- [convergenceTransferPrices: {}] tier: {}, tiers: {}", i + 1, tier, price);
			}
		}

		uint8_t sliversDustCost = msg.getU8();
		uint8_t sliversPerConversion = msg.getU8();
		uint8_t coreSliversCost = msg.getU8();
		uint8_t dustLimitIncreaseCost = msg.getU8();  //

		uint16_t minStoredDustLimit = msg.getU16();
		uint16_t maxStoredDustLimit = msg.getU16();

		uint8_t fusionDustCost = msg.getU8();
		uint8_t convergenceFusionDustCost = msg.getU8();
		uint8_t transferDustCost = msg.getU8();
		uint8_t convergenceTransferDustCost = msg.getU8();

		uint8_t totalSuccess = msg.getU8();
		uint8_t fusionBonusSuccessRate = msg.getU8();
		uint8_t fusionReducedTierLossChance = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format(
			    "--- sliversDustCost: {}, sliversPerConversion: {}, coreSliversCost: {}, dustLimitIncreaseCost: {}, "
			    "\n--- minStoredDustLimit: {}, maxStoredDustLimit: {}, "
			    "\n--- fusionDustCost: {}, convergenceFusionDustCost: {}, transferDustCost: {}, convergenceTransferDustCost: "
			    "{},"
			    "\n--- totalSuccess: {}, fusionBonusSuccessRate: {}, fusionReducedTierLossChance: {}",
			    sliversDustCost, sliversPerConversion, coreSliversCost, dustLimitIncreaseCost, minStoredDustLimit,
			    maxStoredDustLimit, fusionDustCost, convergenceFusionDustCost, transferDustCost, convergenceTransferDustCost,
			    totalSuccess, fusionBonusSuccessRate, fusionReducedTierLossChance);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendTrappers(NetworkMessage& msg, bool printLog = true) {
	try {
		// Secao 1: Itens de fusao (itens elegiveis para fusao, contagem >= 2)
		const uint16_t fusionCount = msg.getU16();
		for (auto i = 0; i < fusionCount; ++i) {
			const uint8_t friendItems = msg.getU8();
			const uint16_t itemId = msg.getU16();
			const uint8_t tier = msg.getU8();
			const uint16_t itemCount = msg.getU16();
			if (printLog) {
				GreenLog log;
				log.out << std::format("  [Fusion {}] friendItems: {}, itemId: {}, tier: {}, count: {}", i, friendItems, itemId,
				                       tier, itemCount);
			}
		}

		// Secao 2: Itens de fusao por convergencia (classificacao-4, agrupados por slot)
		const uint16_t convergenceFusionCount = msg.getU16();
		for (auto i = 0; i < convergenceFusionCount; ++i) {
			const uint8_t itemsInGroup = msg.getU8();
			for (auto j = 0; j < itemsInGroup; ++j) {
				const uint16_t itemId = msg.getU16();
				const uint8_t tier = msg.getU8();
				const uint16_t itemCount = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("  [ConvFusion {}.{}] itemId: {}, tier: {}, count: {}", i, j, itemId, tier, itemCount);
				}
			}
		}

		// Secao 3: Itens de transferencia normal (pares doador -> receptor)
		const uint8_t transferTotalCount = msg.getU8();
		for (auto i = 0; i < transferTotalCount; ++i) {
			const uint16_t donorCount = msg.getU16();
			for (auto j = 0; j < donorCount; ++j) {
				const uint16_t donorItemId = msg.getU16();
				const uint8_t donorTier = msg.getU8();
				const uint16_t donorAmount = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("  [Transfer {}.Donor {}] itemId: {}, tier: {}, count: {}", i, j, donorItemId,
					                       donorTier, donorAmount);
				}
			}

			const uint16_t receiverCount = msg.getU16();
			for (auto j = 0; j < receiverCount; ++j) {
				const uint16_t receiverItemId = msg.getU16();
				const uint16_t receiverAmount = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("  [Transfer {}.Receiver {}] itemId: {}, count: {}", i, j, receiverItemId,
					                       receiverAmount);
				}
			}
		}

		// Secao 4: Itens de transferencia por convergencia (classificacao-4, mesma estrutura)
		const uint8_t convergenceTransferCount = msg.getU8();
		for (auto i = 0; i < convergenceTransferCount; ++i) {
			const uint16_t donorCount = msg.getU16();
			for (auto j = 0; j < donorCount; ++j) {
				const uint16_t donorItemId = msg.getU16();
				const uint8_t donorTier = msg.getU8();
				const uint16_t donorAmount = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("  [ConvTransfer {}.Donor {}] itemId: {}, tier: {}, count: {}", i, j, donorItemId,
					                       donorTier, donorAmount);
				}
			}

			const uint16_t receiverCount = msg.getU16();
			for (auto j = 0; j < receiverCount; ++j) {
				const uint16_t receiverItemId = msg.getU16();
				const uint16_t receiverAmount = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("  [ConvTransfer {}.Receiver {}] itemId: {}, count: {}", i, j, receiverItemId,
					                       receiverAmount);
				}
			}
		}

		// Secao 5: Nivel de po do jogador
		const uint16_t dustLevel = msg.getU16();  // limite atual de armazenamento de po

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- fusionItems: {}, convergenceFusionGroups: {}"
			                       "\n--- transferGroups: {}, convergenceTransferGroups: {}"
			                       "\n--- dustLevel: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), fusionCount,
			                       convergenceFusionCount, transferTotalCount, convergenceTransferCount, dustLevel);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendBrowseForgeHistory(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t currentPage = msg.getU16();
		uint16_t lastPage = msg.getU16();
		uint8_t entryCount = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- currentPage: {}, lastPage: {}, entryCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), currentPage,
			                       lastPage, entryCount);
		}

		for (int i = 0; i < entryCount; ++i) {
			uint32_t timestamp = msg.getU32();
			uint8_t actionType = msg.getU8();
			std::string description = msg.getString();
			uint8_t bonus = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- Entry [{}]: timestamp = {}, actionType = {}, desc = '{}', bonus = {}", i + 1,
				                       timestamp, actionType, description, bonus);
			}
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCloseForgeWindow(NetworkMessage& msg, bool printLog = true) {
	try {
		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
			                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendForgeResult(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t actionType = msg.getU8();  // 0 = fusion, 1 = transfer
		uint8_t convergence = msg.getU8();
		uint8_t success = msg.getU8();
		uint16_t leftItemId = msg.getU16();
		uint8_t leftTier = msg.getU8();
		uint16_t rightItemId = msg.getU16();
		uint8_t rightTier = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- actionType: {} ({}), convergence: {}, success: {}"
			                       "\n--- leftItemId: {}, leftTier: {}, rightItemId: {}, rightTier: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), actionType,
			                       actionType == 0 ? "Fusion" : "Transfer", convergence, success, leftItemId, leftTier,
			                       rightItemId, rightTier);
		}

		if (actionType == 1) {  // Transfer
			msg.getU8();          // 0x00 (no bonus for transfer)
		} else {                // Fusion
			uint8_t bonus = msg.getU8();
			if (printLog) {
				GreenLog log;
				log.out << std::format("--- bonus: {}", bonus);
			}

			if (bonus == 2) {
				uint8_t coreCount = msg.getU8();
				if (printLog) {
					GreenLog log;
					log.out << std::format("--- coreCount: {}", coreCount);
				}
			} else if (bonus >= 4 && bonus <= 8) {
				uint16_t bonusItemId = msg.getU16();
				uint8_t bonusTier = msg.getU8();
				if (printLog) {
					GreenLog log;
					log.out << std::format("--- bonusItemId: {}, bonusTier: {}", bonusItemId, bonusTier);
				}
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCreatureData(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint32_t creatureId = msg.getU32();
		const uint8_t healthPercent = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n creatureId: {}, healthPercent: {}%",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       healthPercent);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_CREATURE_UPDATE_INFO // 0x8B // 139 // REVISADO VERSION 1511
void serverSendCreatureUpdateInfo(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t creatureId = msg.getU32();
		uint8_t infoType = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {}, infoType: {}\n",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       infoType);
		}

		if (infoType == 0) {  // update creature
			getCreature(0, msg);
		} else if (infoType == 11) {  // mana percent
			uint8_t manaPercent = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- manaPercent: {}", manaPercent);
			}

		} else if (infoType == 12) {  // show status
			bool showStatus = msg.getBool();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- showStatus: {}", showStatus ? "true" : "false");
			}

		} else if (infoType == 13) {  // vocation client id
			uint8_t vocationClientId = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- vocationClientId: {}", vocationClientId);
			}

		} else if (infoType == 14) {  // creature icon
			getCreatureIcon(msg);
		} else {
			throw std::runtime_error(std::format("Unknown SERVER_CREATURE_UPDATE_INFO infoType: {} (0x{:02X}) for creature "
			                                     "{} - cannot determine packet length",
			                                     static_cast<unsigned>(infoType), infoType, creatureId));
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCreatureLight(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t creatureId = msg.getU32();
		uint8_t level = msg.getU8();
		uint8_t color = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {}, level: {}, color: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       level, color);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCreatureOutfit(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t creatureId = msg.getU32();
		uint16_t outfitLooktype = getOutfit(msg);
		uint16_t mountLooktype = getMount(msg);
		ttrace::protocol::otcr::readOutfitExtras(msg);

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {}, outfitLooktype: {}, mountLooktype: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       outfitLooktype, mountLooktype);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_CREATURE_SPEED // 0x8F // 143
// Referencia: otclient/src/client/protocolgameparse.cpp:2297 (parseCreatureSpeed)
// baseSpeed U16: somente se version >= 1059
void serverSendCreatureSpeed(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		uint32_t creatureId = msg.getU32();
		uint16_t baseSpeed = 0;
		if (protocolVersion >= 1059) {
			baseSpeed = msg.getU16();
		}
		uint16_t speed = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {}, baseSpeed: {}, speed: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       baseSpeed, speed);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCreatureSkull(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t creatureId = msg.getU32();
		uint8_t skull = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {}, skull: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       skull);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCreatureShield(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t creatureId = msg.getU32();
		uint8_t shield = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {}, shield: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       shield);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCreatureWalkthrough(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t creatureId = msg.getU32();
		uint8_t walkthroughByte = msg.getU8();
		bool walkthrough = (walkthroughByte == 0x00);  // 0x00 = walkthrough, 0x01 = not walkthrough

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {}, walkthrough: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       walkthrough);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_CREATURE_SQUARE // 0x93 // 147 (parseCreaturesMark em otclient)
// Referencia: otclient/src/client/protocolgameparse.cpp:3671 (parseCreaturesMark)
// Layout:
//   U32 creatureId
//   U8  isPermanent (somente se version >= 1076; em legacy e sempre false/ausente)
//   U8  markType
void serverSendCreatureSquare(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		uint32_t creatureId = msg.getU32();
		uint8_t permanent = 0;
		if (protocolVersion >= 1076) {
			permanent = msg.getU8();
		}
		uint8_t squareColor = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {}, color: {}, permanentFlag: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       squareColor, permanent);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendPlayerHelpers(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t creatureId = msg.getU32();
		uint16_t helpers = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {}, helpers: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       helpers);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_CREATURE_TYPE // 0x95 // 149 // REVISADO OTCLIENT E CANARY >=1405
void serverSendCreatureType(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t creatureId = msg.getU32();
		uint8_t creatureType = msg.getU8();

		std::optional<uint32_t> masterId;
		if (creatureType == CreatureTypeEnums::CREATURETYPE_SUMMON_PLAYER) {  // Summon
			masterId = msg.getU32();
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- creatureId: {}, type: {}{}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), creatureId,
			                       creatureType, masterId.has_value() ? std::format(", masterId: {}", *masterId) : "");
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_EDIT_TEXT // 0x96 // 150
// Referencia: otclient/src/client/protocolgameparse.cpp:2357 (parseEditText)
// Layout:
//   U32 windowId
//   itemId: getItem (version >= 1010) OU U16 itemId (legacy)
//   U16 maxLength
//   String text
//   String writer
//   U8 suffix  (somente se version >= 1281)
//   String date (somente se GameWritableDate, version >= 790)
void serverSendEditText(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		uint32_t windowId = msg.getU32();

		uint16_t itemId = 0;
		if (protocolVersion >= 1010) {
			itemId = getItem(0, msg);
		} else {
			itemId = msg.getU16();
		}

		uint16_t maxLength = msg.getU16();
		std::string text = msg.getString();
		std::string writer = msg.getString();

		uint8_t suffix = 0;
		if (protocolVersion >= 1281) {
			suffix = msg.getU8();
		}

		std::string date;
		if (protocolVersion >= 790) {  // GameWritableDate
			date = msg.getString();
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- windowId: {}, itemId: {} (itemNameDatabase: '{}'), maxLen: {}"
			                       "\n--- writer: '{}', suffix: {}, date: '{}', text: '{}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), windowId,
			                       itemId, itemNameDatabase, maxLength, writer, suffix, date, text.substr(0, 50));
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendEditList(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t doorId = msg.getU8();
		uint32_t windowId = msg.getU32();
		std::string text = msg.getString();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- doorId: {}, windowId: {}, text: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), doorId,
			                       windowId, text.substr(0, 100));
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendGameNews(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint32_t categoryId = msg.getU32();
		const uint8_t pageNumber = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- category: {}, page: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), categoryId,
			                       pageNumber);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_DEPOT_SEARCH_DETAIL // 0x99 // 153
void serverSendDepotSearchDetail(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint16_t itemId = msg.getU16();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		// Tier opcional: se o item tem upgradeClassification > 0
		uint8_t tier = 0;
		bool hasTier = false;
		if (db.hasItem(itemId)) {
			const auto& itemType = db.getItemDatabase(itemId);
			if (itemType.upgradeClassification > 0) {
				tier = msg.getU8();
				hasTier = true;
			}
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- itemId: {} (itemNameDatabase: '{}'){}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemId,
			                       itemNameDatabase, hasTier ? std::format(", tier: {}", tier) : "");
		}

		// Itens no Depot
		const uint32_t depotCount = msg.getU32();
		const uint8_t depotItemsSize = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("--- Depot: totalCount={}, displayItems={}", depotCount, depotItemsSize);
		}

		for (uint8_t i = 0; i < depotItemsSize; ++i) {
			getItem(0, msg, printLog);
		}

		// Itens na Inbox
		const uint32_t inboxCount = msg.getU32();
		const uint8_t inboxItemsSize = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("--- Inbox: totalCount={}, displayItems={}", inboxCount, inboxItemsSize);
		}

		for (uint8_t i = 0; i < inboxItemsSize; ++i) {
			getItem(0, msg, printLog);
		}

		// Itens no Stash
		const uint8_t hasStash = msg.getU8();

		if (hasStash > 0) {
			const uint16_t stashItemId = msg.getU16();
			const uint32_t stashCount = msg.getU32();

			if (printLog) {
				std::string stashItemName = db.getItemName(stashItemId);
				GreenLog log;
				log.out << std::format("--- Stash: itemId={} (itemNameDatabase: '{}'), count={}", stashItemId, stashItemName,
				                       stashCount);
			}
		} else {
			if (printLog) {
				GreenLog log;
				log.out << std::format("--- Stash: empty");
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_CLOSE_DEPOT_SEARCH // 0x9A // 154
void serverSendCloseDepotSearch(NetworkMessage& msg, bool printLog = true) {
	// Pacote vazio - sem dados adicionais
	if (printLog) {
		GreenLog log;
		log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
		                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
	}
}

void serverSendBlessDialog(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t totalBless = msg.getU8();
		for (auto i = 0; i < totalBless; ++i) {
			const uint16_t blessBitwise = msg.getU16();    // blessing bitmask (1 << blessingValue)
			const uint8_t playerBlessCount = msg.getU8();  // times obtained via NPC
			const uint8_t storeBlessCount = msg.getU8();   // times obtained via Store
			if (printLog) {
				GreenLog log;
				log.out << std::format("  [Bless {}] bitwise: {}, playerCount: {}, storeCount: {}", i, blessBitwise,
				                       playerBlessCount, storeBlessCount);
			}
		}

		const uint8_t premium = msg.getU8();       // isPromoted
		const uint8_t promotion = msg.getU8();     // promotion reduction bonus (30%)
		const uint8_t pvpMinXpLoss = msg.getU8();  // min exp/skill loss % on PvP death
		const uint8_t pvpMaxXpLoss = msg.getU8();  // max exp/skill loss % on PvP death
		const uint8_t pveExpLoss = msg.getU8();    // exp loss % on PvE death
		const uint8_t equipPvpLoss = msg.getU8();  // equipment loss % on PvP death
		const uint8_t equipPveLoss = msg.getU8();  // equipment loss % on PvE death
		const uint8_t skull = msg.getU8();         // has red/black skull
		const uint8_t aol = msg.getU8();           // wearing Amulet of Loss

		const uint8_t logCount = msg.getU8();
		for (auto i = 0; i < logCount; ++i) {
			const uint32_t timestamp = msg.getU32();             // Unix timestamp of death
			const uint8_t colorMessage = msg.getU8();            // text color identifier
			const std::string historyMessage = msg.getString();  // death description
			if (printLog) {
				GreenLog log;
				log.out << std::format("  [DeathLog {}] timestamp: {}, color: {}, message: '{}'", i, timestamp, colorMessage,
				                       historyMessage);
			}
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- blessings: {}, premium: {}, promotion: {}"
			                       "\n--- pvpMinXpLoss: {}, pvpMaxXpLoss: {}, pveExpLoss: {}"
			                       "\n--- equipPvpLoss: {}, equipPveLoss: {}, skull: {}, aol: {}"
			                       "\n--- deathLogs: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), totalBless,
			                       premium, promotion, pvpMinXpLoss, pvpMaxXpLoss, pveExpLoss, equipPvpLoss, equipPveLoss,
			                       skull, aol, logCount);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendBlessings(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());
		uint16_t blessings = msg.getU16();
		uint8_t count = msg.getU8();

		uint8_t cipsoftUnknown1 = 0;
		uint16_t cipsoftUnknown2 = 0;
		if (OPENTIBIASERVER_TYPE == "CIPSOFT" && protocolVersion >= 1524) {
			cipsoftUnknown1 = msg.getU8();
			cipsoftUnknown2 = msg.getU16();
		}

		if (printLog) {
			GreenLog log;
			if (OPENTIBIASERVER_TYPE == "CIPSOFT") {
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- blessings: 0x{:04X}, count: {}, unknown1: 0x{:02X}, unknown2: 0x{:04X}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), blessings,
				                       count, cipsoftUnknown1, cipsoftUnknown2);
			} else {
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- blessings: 0x{:04X}, count: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), blessings,
				                       count);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendPreset(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t presetId = msg.getU32();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- presetId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), presetId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_PREMIUM_TRIGGER // 0x9E // 158
// Referencia: otclient/src/client/protocolgameparse.cpp:2396 (parsePremiumTrigger)
// Layout: U8 triggerCount + N x U8 triggers + (se version <= 1096) U8 extra
void serverSendPremiumTrigger(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		const uint8_t triggerCount = msg.getU8();
		for (int i = 0; i < triggerCount; ++i) {
			const uint8_t triggerType = msg.getU8();  // premium trigger type (e.g. train offline, xp boost, market, etc.)
			if (printLog) {
				GreenLog log;
				log.out << std::format("  [{}] triggerType: {}", i, triggerType);
			}
		}

		if (protocolVersion <= 1096) {
			(void)msg.getU8();  // byte extra legacy (== 1)
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- triggerCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       triggerCount);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendPlayerDataBasic(NetworkMessage& msg, bool printLog = true) {
	try {
		// Referencia: otclient/src/client/protocolgameparse.cpp:2410 (parsePlayerInfo)
		// Feature gates:
		//   GamePremiumExpiration: version >= 1038 (expiration u32)
		//   GamePrey:              version >= 1100 (preyEnabled u8)
		//   GameUshortSpell:       version >= 1300 (spell id u16 vs u8)
		//   magicShield u8:        version >= 1281
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		bool isPremium = msg.getBool();

		uint32_t premiumExpiration = 0;
		if (protocolVersion >= 1038) {
			premiumExpiration = msg.getU32();
		}

		uint8_t vocation = msg.getU8();

		bool preyEnabled = false;
		if (protocolVersion >= 1100) {
			preyEnabled = msg.getBool();
		}

		uint16_t spellCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- premium: {}, expiration: {}, vocation: {}, prey: {}"
			                       "\n--- spells: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       isPremium ? "yes" : "no", premiumExpiration, vocation, preyEnabled ? "yes" : "no",
			                       spellCount);
		}

		for (auto i = 0; i < spellCount; ++i) {
			uint16_t spell = 0;
			if (protocolVersion >= 1300) {
				spell = msg.getU16();
			} else {
				spell = msg.getU8();
			}

			if (printLog) {
				GreenLog log;
				log.out << std::format("- [{}]spell: {}", i + 1, spell);
			}
		}

		if (protocolVersion >= 1281) {
			uint8_t magicShield = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- magicShield: {}", magicShield);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_PLAYER_STATS // 0xA0 // 160
// Referencia: otclient/src/client/protocolgameparse.cpp:2444 (parsePlayerStats)
// Feature gates (enabled at version >=):
//   GameDoubleHealth          >= 1300 (health/mana/manaShield U32 vs U16)
//   GameDoubleFreeCapacity    >= 840  (freeCapacity U32 vs U16)
//   GameTotalCapacity         >= 910  (u32, somente se version < 1281)
//   GameDoubleExperience      >= 870  (experience U64 vs U32)
//   GameLevelU16              >= 760  (level U16 vs U8)
//   GameExperienceBonus       >= 1054 (xp boost block)
//   GameSoul                  >= 750  (soul U8)
//   GamePlayerStamina         >= 780  (stamina U16)
//   GameSkillsBase            >= 910  (baseSpeed U16)
//   GamePlayerRegenerationTime>= 910  (regeneration U16)
//   GameOfflineTrainingTime   >= 960  (training U16)
// manaShield/maxManaShield: somente para version >= 1281
// levelPercent: U16/100 em Canary >=1512, senao U8
void serverSendPlayerStats(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		uint32_t health = (protocolVersion >= 1300) ? msg.getU32() : msg.getU16();
		uint32_t maxHealth = (protocolVersion >= 1300) ? msg.getU32() : msg.getU16();
		uint32_t freeCapacity = (protocolVersion >= 840) ? msg.getU32() : msg.getU16();

		uint32_t totalCapacity = 0;
		if (protocolVersion < 1281 && protocolVersion >= 910) {
			totalCapacity = msg.getU32();
		}

		uint64_t experience = (protocolVersion >= 870) ? msg.getU64() : msg.getU32();
		uint16_t level = (protocolVersion >= 760) ? msg.getU16() : msg.getU8();

		double levelPercent = 0.0;
		if (protocolVersion >= 1512) {
			uint16_t levelPercentX100 = msg.getU16();
			levelPercent = levelPercentX100 / 100.0;
		} else {
			uint8_t levelPercentU8 = msg.getU8();
			levelPercent = levelPercentU8;
		}

		// Bloco de boost de XP: ativo somente com GameExperienceBonus (>= 1054)
		uint16_t baseXpGain = 0;
		uint16_t voucherAddend = 0;
		uint16_t displayGrindingXpBoost = 0;
		uint16_t displayXpBoostPercent = 0;
		uint16_t staminaXpBoost = 0;
		if (protocolVersion >= 1054) {
			if (protocolVersion <= 1096) {
				// Legacy: um double com o multiplicador base de XP
				(void)msg.getDouble();
			} else {
				baseXpGain = msg.getU16();
				if (protocolVersion < 1281) {
					voucherAddend = msg.getU16();
				}
				displayGrindingXpBoost = msg.getU16();
				displayXpBoostPercent = msg.getU16();
				staminaXpBoost = msg.getU16();
			}
		}

		uint32_t mana = (protocolVersion >= 1300) ? msg.getU32() : msg.getU16();
		uint32_t maxMana = (protocolVersion >= 1300) ? msg.getU32() : msg.getU16();

		// Magic level: apenas em protocolos antigos (<1281). Em >=1281 vem em SERVER_PLAYER_SKILLS.
		if (protocolVersion < 1281) {
			(void)msg.getU8();  // magicLevel
			if (protocolVersion >= 910) {
				(void)msg.getU8();  // baseMagicLevel (GameSkillsBase)
			}
			(void)msg.getU8();  // magicLevelPercent
		}

		uint8_t soul = (protocolVersion >= 750) ? msg.getU8() : 0;
		uint16_t stamina = (protocolVersion >= 780) ? msg.getU16() : 0;
		uint16_t baseSpeed = (protocolVersion >= 910) ? msg.getU16() : 0;
		uint16_t regeneration = (protocolVersion >= 910) ? msg.getU16() : 0;
		uint16_t training = (protocolVersion >= 960) ? msg.getU16() : 0;

		uint16_t expBoostTime = 0;
		bool enableExpBoostInStore = false;
		if (protocolVersion >= 1097) {
			expBoostTime = msg.getU16();
			enableExpBoostInStore = msg.getBool();
		}

		uint32_t manaShield = 0;
		uint32_t maxManaShield = 0;
		if (protocolVersion >= 1281) {
			if (protocolVersion >= 1300) {
				manaShield = msg.getU32();
				maxManaShield = msg.getU32();
			} else {
				manaShield = msg.getU16();
				maxManaShield = msg.getU16();
			}
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format(
			    "[SERVER] Opcode: 0x{:02X} ({}) - {}"
			    "\n--- HP: {}/{}, FreeCap: {}, TotalCap: {}, Exp: {}, Level: {} ({}%), "
			    "\n--- BaseExpGain: {}, voucher: {}, displayGrindingXpBoost {}, displayXpBoostPercent {}, staminaXpBoost {}, "
			    "\n--- Mana: {}/{}, Soul: {}, Stamina: {}, BaseSpeed: {}, regeneration: {}, training: {}, "
			    "\n--- expBoostTime: {}, enableExpBoostInStore: {}, manaShield: {}/{}",
			    msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), health, maxHealth, freeCapacity,
			    totalCapacity, experience, level, levelPercent, baseXpGain, voucherAddend, displayGrindingXpBoost,
			    displayXpBoostPercent, staminaXpBoost, mana, maxMana, soul, stamina, baseSpeed, regeneration, training,
			    expBoostTime, enableExpBoostInStore ? "true" : "false", manaShield, maxManaShield);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_PLAYER_SKILLS // 0xA1 // 161
// Referencia: otclient/src/client/protocolgameparse.cpp:2535 (parsePlayerSkills)
// Feature gates:
//   >= 1281           magic level block (u16 x3 + u16 percent /100)
//   GameDoubleSkills  >= 1035  (skill level U16 vs U8)
//   GameSkillsBase    >= 910   (baseLevel presente)
//   GameBaseSkillU16  >= 1035  (baseLevel U16 vs U8)
//   >= 1281           base+loyalty U16 + levelPercent U16/100 (vs U8 legacy)
// O loop de "magicLevelExtraElementsList" e uma extensao Canary (nao esta no otclient
// upstream) — mantemos para compatibilidade com o servidor alvo.
void serverSendPlayerSkills(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		uint16_t magicLevel = 0;
		uint16_t baseMagicLevel = 0;
		uint16_t loyaltyMagicLevel = 0;
		uint16_t magicLevelPercent = 0;

		if (protocolVersion >= 1281) {
			magicLevel = msg.getU16();
			baseMagicLevel = msg.getU16();
			loyaltyMagicLevel = msg.getU16();  // base + loyalty bonus
			magicLevelPercent = msg.getU16();  // percent * 100
		}
		// Em protocolos < 1281 o magicLevel vem em parsePlayerStats (ja gated la).

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- Skill Magic - Level: {} ({}%) (base: {}, loyalty: {})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), magicLevel,
			                       magicLevelPercent / 100.00f, baseMagicLevel, loyaltyMagicLevel);
		}

		// Loop para habilidades basicas (Fist..Fishing = 7 skills)
		for (int skill = 0; skill <= 6; ++skill) {
			uint16_t level = (protocolVersion >= 1035) ? msg.getU16() : msg.getU8();  // GameDoubleSkills
			uint16_t baseLevel = level;
			if (protocolVersion >= 910) {                                          // GameSkillsBase
				baseLevel = (protocolVersion >= 1035) ? msg.getU16() : msg.getU8();  // GameBaseSkillU16
			}
			uint16_t loyaltyLevel = 0;
			uint16_t levelPercent = 0;
			if (protocolVersion >= 1281) {
				loyaltyLevel = msg.getU16();  // base + loyalty bonus
				levelPercent = msg.getU16();  // percent * 100
			} else {
				levelPercent = msg.getU8();  // percent direto
			}

			if (printLog) {
				GreenLog log;
				log.out << std::format("- Skill Id: {} - Level: {} ({}%) (base: {}, loyalty: {})", skill, level,
				                       (protocolVersion >= 1281 ? levelPercent / 100.00f : levelPercent), baseLevel,
				                       loyaltyLevel);
			}
		}

		uint8_t magicLevelExtraElementsList = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("--- magicLevelExtraElementsList: {}", magicLevelExtraElementsList);
		}

		// Loop para elementos extras de nivel magico
		for (int i = 0; i < magicLevelExtraElementsList; ++i) {
			uint8_t elementalValue = msg.getU8();
			uint16_t extraMagicLevelByElement = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- [{}] elementalValue: {}, extraMagicLevelByElement {}", i + 1, elementalValue,
				                       extraMagicLevelByElement);
			}
		}

		uint32_t capacity = msg.getU32();      // capacidade base + bonus
		uint32_t baseCapacity = msg.getU32();  // capacidade base

		uint16_t DamageHealing = msg.getU16();

		uint16_t attackValue = msg.getU16();
		uint8_t combatType = msg.getU8();
		double elementalAttack = msg.getDouble();
		uint8_t elementType = msg.getU8();

		double lifeLeechAmount = msg.getDouble();
		double manaLeechAmount = msg.getDouble();
		double criticalHitChance = msg.getDouble();
		double criticalHitDamage = msg.getDouble();
		double onslaught = msg.getDouble();

		uint16_t defenseValue = msg.getU16();
		uint16_t armorValue = msg.getU16();
		uint16_t mantra = 0;
		if (protocolVersion >= 1500) {
			mantra = msg.getU16();
		}
		double mitigation = msg.getDouble();
		double dodgeRuse = msg.getDouble();
		uint16_t reflectFlat = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format(
			    "--- capacity: {}, baseCapacity: {}, DamageHealing: {}, attackValue: {}, combatType: {}"
			    "\n--- elementalAttack: {}, elementType: {}, lifeLeechAmount: {}, manaLeechAmount: {}, criticalHitChance: {}"
			    "\n--- criticalHitDamage: {}, onslaught: {}, defenseValue: {}, armorValue: {}, mantra: {}, mitigation: {}, "
			    "dodgeRuse: {}, reflectFlat: {}",
			    capacity, baseCapacity, DamageHealing, attackValue, combatType, elementalAttack, elementType, lifeLeechAmount,
			    manaLeechAmount, criticalHitChance, criticalHitDamage, onslaught, defenseValue, armorValue, mantra,
			    mitigation, dodgeRuse, reflectFlat);
		}

		// Valores de absorcao de combate
		uint8_t combatsCount = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("--- combatsCount: {}", combatsCount);
		}

		for (int i = 0; i < combatsCount; i++) {
			uint8_t absorbCombatType = msg.getU8();
			double value = msg.getDouble();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- Combat Absorb: type: {}, value: {}", absorbCombatType, value);
			}
		}

		// Bonus de forja
		double momentum = msg.getDouble();
		double transcendence = msg.getDouble();
		double amplification = msg.getDouble();

		if (printLog) {
			GreenLog log;
			log.out << std::format("--- momentum: {}, transcendence: {}, amplification: {}", momentum, transcendence,
			                       amplification);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_PLAYER_FLAGS // 0xA2 // 162 (parsePlayerState em otclient)
// Referencia: otclient/src/client/protocolgameparse.cpp:2663 (parsePlayerState)
// Feature gates (enabled at version >=):
//   >= 1405: states como U64
//   >= 1281 && < 1405: states como U32
//   < 1281: GamePlayerStateU16 (>=780) U16 vs U8
// specialFlags (iconsCounter) U8: somente com GamePlayerStateCounter (>= 1320)
void serverSendPlayerFlags(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		uint64_t normalFlags = 0;
		if (protocolVersion >= 1281) {
			if (protocolVersion >= 1405) {
				normalFlags = msg.getU64();
			} else {
				normalFlags = msg.getU32();
			}
		} else {
			if (protocolVersion >= 780) {
				normalFlags = msg.getU16();
			} else {
				normalFlags = msg.getU8();
			}
		}

		uint8_t specialFlags = 0;
		if (protocolVersion >= 1320) {
			specialFlags = msg.getU8();  // GamePlayerStateCounter (iconsCounter)
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- normalFlags: {}, specialFlags: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), normalFlags,
			                       specialFlags);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCancelAttack(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t unknown = msg.getU32();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- unknown: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), unknown);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendSpellDelay(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t spellId = msg.getU16();
		uint32_t time = msg.getU32();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- spellId: {}, time: {}ms",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), spellId,
			                       time);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendSpellGroupDelay(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t groupId = msg.getU8();
		uint32_t delay = msg.getU32();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- groupId: {}, delay: {}ms",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), groupId,
			                       delay);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendMultiUseDelay(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t delay = msg.getU32();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- delay: {}ms",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), delay);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendFightModes(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t fightMode = msg.getU8();
		uint8_t chaseMode = msg.getU8();
		uint8_t safeMode = msg.getU8();
		uint8_t pvpMode = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- fightMode: {}, chaseMode: {}, safeMode: {}, pvpMode: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), fightMode,
			                       chaseMode, safeMode, pvpMode);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendSetStoreDeepLink(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t unknownU16 = msg.getU16();
		uint8_t storeServiceType = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- unknownU16: {}, storeServiceType: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), unknownU16,
			                       storeServiceType);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendRestingAreaState(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t zone = msg.getU8();             // protection (resting area flag)
		uint8_t state = msg.getU8();            // daily streak state
		std::string message = msg.getString();  // bonus description

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- zone: {}, state: {}, message: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), zone, state,
			                       message);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_TALK // 0xAA // 170 // REVISADO VERSION 1511
// SERVER_TALK // 0xAA // 170
// Referencia: otclient/src/client/protocolgameparse.cpp:2716 (parseTalk)
// Feature gates:
//   GameMessageStatements >= 770  (statement U32)
//   >= 1281 && statement > 0      (suffix U8, apos nome)
//   GameMessageLevel      >= 780  (speakerLevel U16)
void serverSendTalk(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		uint32_t statement = 0;
		if (protocolVersion >= 770) {
			statement = msg.getU32();
		}

		std::string speakerName = msg.getString();

		bool isTraded = false;
		if (statement > 0 && protocolVersion >= 1281) {
			isTraded = msg.getBool();  // suffix / isTraded flag
		}

		uint16_t speakerLevel = 0;
		if (protocolVersion >= 780) {
			speakerLevel = msg.getU16();
		}

		uint8_t messageModeByte = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- statement: {}, speakerName: {}, isTraded: {}"
			                       "\n--- speakerLevel: {}, messageModeByte: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), statement,
			                       speakerName, isTraded ? "true" : "false", speakerLevel, messageModeByte);
		}

		using ttrace::protocol::enums::SpeakClasses;

		switch (messageModeByte) {
		// sendCreatureSay (canary): U8 type + Position pos + String text
		case SpeakClasses::TALKTYPE_SAY:
		case SpeakClasses::TALKTYPE_WHISPER:
		case SpeakClasses::TALKTYPE_YELL:
		case SpeakClasses::TALKTYPE_SPELL_USE:
		case SpeakClasses::TALKTYPE_PRIVATE_NP:
		case SpeakClasses::TALKTYPE_PRIVATE_PN:
		case SpeakClasses::TALKTYPE_MONSTER_SAY:
		case SpeakClasses::TALKTYPE_MONSTER_YELL:
		case SpeakClasses::TALKTYPE_MONSTER_LAST_OLDPROTOCOL:
		// Modos customizados de OTs (PaulistinhaOT etc) que seguem o mesmo
		// layout Position + text. Adicionar aqui novos opcodes conforme
		// aparecerem no log "Unknown SERVER_TALK messageModeByte: 0xXX".
		case SpeakClasses::TALKTYPE_CUSTOM_52: {
			Position pos = msg.getPosition();
			std::string text = msg.getString();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- pos = ({},{},{}), text = '{}'", pos.x, pos.y, pos.z, text.substr(0, 100));
			}

			break;
		}

		// sendToChannel (canary): U8 type + U16 channelId + String text
		case SpeakClasses::TALKTYPE_CHANNEL_MANAGER:
		case SpeakClasses::TALKTYPE_CHANNEL_Y:
		case SpeakClasses::TALKTYPE_CHANNEL_O:
		case SpeakClasses::TALKTYPE_CHANNEL_R1:
		case SpeakClasses::TALKTYPE_CHANNEL_R2: {
			uint16_t channelId = msg.getU16();
			std::string text = msg.getString();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- channelId = {}, text = '{}'", channelId, text.substr(0, 100));
			}

			break;
		}

		// sendPrivateMessage (canary): U8 type + String text
		case SpeakClasses::TALKTYPE_PRIVATE_FROM:
		case SpeakClasses::TALKTYPE_PRIVATE_TO:
		case SpeakClasses::TALKTYPE_BROADCAST:
		case SpeakClasses::TALKTYPE_PRIVATE_RED_FROM:
		case SpeakClasses::TALKTYPE_PRIVATE_RED_TO: {
			std::string text = msg.getString();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- text = '{}'", text.substr(0, 100));
			}

			break;
		}

		default: {
			// Modo de mensagem desconhecido. Nao podemos continuar parseando porque
			// nao sabemos o tamanho do payload, e qualquer "pulo" cego desalinharia
			// o stream e faria o loop em parseServerEncryptionXteaPackets interpretar
			// os bytes restantes como pacotes falsos (cascade de erros).
			// Lancamos uma excecao para que logException emita o byte analysis com
			// historico, e o caller (parseServerPacket) consuma o resto da mensagem.
			throw std::runtime_error(
			    std::format("Unknown SERVER_TALK messageModeByte: 0x{:02X} ({}) - cannot determine packet length",
			                messageModeByte, static_cast<unsigned>(messageModeByte)));
		}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendNpcDialogOptions(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());
		if (protocolVersion < 1512) {
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- Skipped - protocol {} < 1512",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
				                       protocolVersion);
			}
			return;
		}

		const uint8_t UNKNOWN = msg.getU8();

		const uint8_t conversationId = msg.getU8();
		if (conversationId == 0) {
			const uint8_t UNKNOWN2 = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- UNKNOWN: {}, conversationId: {}, UNKNOWN2: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), UNKNOWN,
				                       conversationId, UNKNOWN2);
			}

			return;
		}

		const uint32_t npcId = msg.getU32();
		const uint8_t optionCount = msg.getU8();

		/*
		id: 0, text: 'trade'
		id: 1, text: 'trade potions' ??
		id: 2, text: 'trade equippeds' ??
		id: 3, text: 'passage'
		id: 4, text: 'deposit all'
		id: 5, text: 'withdraw'
		id: 6, text: 'balance'
		id: 7, text: 'yes'
		id: 8, text: 'no'
		id: 9, text: 'bye'
		*/

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- UNKNOWN: {}, conversationId: {}, npcId: {}, optionCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), UNKNOWN,
			                       conversationId, npcId, optionCount);
		}

		for (auto i = 0; i < optionCount; ++i) {
			const uint8_t optionId = msg.getU8();
			const std::string optionText = msg.getString();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- Option {} -> id: {}, text: '{}'", i + 1, optionId, optionText.substr(0, 100));
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendChannelsDialog(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t channelCount = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- channelCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       channelCount);
		}

		for (auto i = 0; i < channelCount; ++i) {
			uint16_t channelId = msg.getU16();
			std::string channelName = msg.getString();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- [{}] id = {}, name = '{}'", i + 1, channelId, channelName);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendChannel(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t channelId = msg.getU16();
		std::string channelName = msg.getString();

		uint16_t userCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- channelId: {}, name: '{}', userCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), channelId,
			                       channelName, userCount);
		}

		// Ler numero exato de usuarios conforme especificado
		for (auto i = 0; i < userCount; ++i) {
			std::string userName = msg.getString();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- User {}: '{}'", i, userName);
			}
		}

		// Ler numero exato de usuarios convidados conforme especificado
		uint16_t invitedCount = msg.getU16();
		for (auto i = 0; i < invitedCount; ++i) {
			std::string invitedName = msg.getString();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- Invited {}: '{}'", i, invitedName);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendOpenPrivateChannel(NetworkMessage& msg, bool printLog = true) {
	try {
		std::string receiver = msg.getString();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- receiver: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), receiver);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendRuleViolationChannel(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t channelId = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- channelId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), channelId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendExperienceTracker(NetworkMessage& msg, bool printLog = true) {
	try {
		uint64_t rawExp = msg.getU64();
		uint64_t finalExp = msg.getU64();

		ttrace::web::captureExpEvent(rawExp, finalExp);

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- rawExp: {}, finalExp: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), rawExp,
			                       finalExp);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_GOLDEN_OUTFIT_MEMORIAL // 0xB0 // 176
// Custom (TFS paulistinha) — UI do "Golden/Royal Outfit Memorial" (lista de jogadores que pagaram outfit dourado/royal).
// Layout (data/actions/scripts/Meus/goldenOutfitMemorial.lua):
//   addByte(0xB0)
//   addU32 GOLDEN_OUTFIT_PRICE_ARMOR  (basic)
//   addU32 GOLDEN_OUTFIT_PRICE_HELMET
//   addU32 GOLDEN_OUTFIT_PRICE_FULL
//   3x { addU16 count + addString*count }    -- spenders golden (basic / one-addon / full)
//   3x { addU16 silverPrice + addU16 goldenPrice } -- royal prices por slot
//   3x { addU16 count + addString*count }    -- spenders royal (basic / one-addon / full)
//
// Substitui o legacy SERVER_RULE_VIOLATION_CANCEL (Tibia <= 11), removido em protocolos modernos.
void serverSendGoldenOutfitMemorial(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint32_t priceArmor = msg.getU32();
		const uint32_t priceHelmet = msg.getU32();
		const uint32_t priceFull = msg.getU32();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- GOLDEN prices: basic={} addon={} full={}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), priceArmor,
			                       priceHelmet, priceFull);
		}

		// Tres listas de spenders do Golden Outfit (basic / com addon / full)
		static constexpr const char* GOLDEN_LABELS[3] = {"basic", "one-addon", "full"};
		for (int i = 0; i < 3; ++i) {
			const uint16_t count = msg.getU16();
			if (printLog) {
				GreenLog log;
				log.out << std::format("--- GOLDEN spenders [{}] count={}", GOLDEN_LABELS[i], count);
			}
			for (uint16_t j = 0; j < count; ++j) {
				const std::string name = msg.getString();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    [{}] {}", j + 1, name);
				}
			}
		}

		// Tres slots de preco do Royal Outfit (silver tokens + golden tokens)
		for (int i = 0; i < 3; ++i) {
			const uint16_t silver = msg.getU16();
			const uint16_t golden = msg.getU16();
			if (printLog) {
				GreenLog log;
				log.out << std::format("--- ROYAL prices slot {}: silver={} golden={}", i + 1, silver, golden);
			}
		}

		// Tres listas de spenders do Royal Outfit
		static constexpr const char* ROYAL_LABELS[3] = {"basic", "one-addon", "full"};
		for (int i = 0; i < 3; ++i) {
			const uint16_t count = msg.getU16();
			if (printLog) {
				GreenLog log;
				log.out << std::format("--- ROYAL spenders [{}] count={}", ROYAL_LABELS[i], count);
			}
			for (uint16_t j = 0; j < count; ++j) {
				const std::string name = msg.getString();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    [{}] {}", j + 1, name);
				}
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendHighscores(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t noData = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- noData: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), noData);
		}

		if (noData != 0) {
			return;
		}

		// Mundos
		uint8_t worldCount = msg.getU8();
		for (auto i = 0; i < worldCount; ++i) {
			std::string worldName = msg.getString();
			if (printLog) {
				GreenLog log;
				log.out << std::format("- World [{}]: '{}'", i + 1, worldName);
			}
		}

		std::string selectedWorld = msg.getString();
		uint8_t gameWorldCategory = msg.getU8();
		uint8_t battlEyeWorldType = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("--- selectedWorld: '{}', gameWorldCategory: {}, battlEyeWorldType: {}", selectedWorld,
			                       gameWorldCategory, battlEyeWorldType);
		}

		// Vocacoes
		uint8_t vocationCount = msg.getU8();
		for (auto i = 0; i < vocationCount; ++i) {
			uint32_t vocationId = msg.getU32();
			std::string vocationName = msg.getString();
			if (printLog) {
				GreenLog log;
				log.out << std::format("- Vocation [{}]: id = {}, name = '{}'", i + 1, vocationId, vocationName);
			}
		}

		uint32_t selectedVocation = msg.getU32();

		// Categorias
		uint8_t categoryCount = msg.getU8();
		for (auto i = 0; i < categoryCount; ++i) {
			uint8_t categoryId = msg.getU8();
			std::string categoryName = msg.getString();
			if (printLog) {
				GreenLog log;
				log.out << std::format("- Category [{}]: id = {}, name = '{}'", i + 1, categoryId, categoryName);
			}
		}

		uint8_t selectedCategory = msg.getU8();
		uint16_t currentPage = msg.getU16();
		uint16_t totalPages = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("--- selectedVocation: {}, selectedCategory: {}, page: {}/{}", selectedVocation,
			                       selectedCategory, currentPage, totalPages);
		}

		// Personagens
		uint8_t characterCount = msg.getU8();
		for (auto i = 0; i < characterCount; ++i) {
			uint32_t rank = msg.getU32();
			std::string characterName = msg.getString();
			std::string loyaltyTitle = msg.getString();
			uint8_t vocationId = msg.getU8();
			std::string world = msg.getString();
			uint16_t level = msg.getU16();
			uint8_t isCurrentPlayer = msg.getU8();
			uint64_t points = msg.getU64();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- Rank {}: '{}' (title: '{}', voc: {}, world: '{}', lvl: {}, self: {}, pts: {})", rank,
				                       characterName, loyaltyTitle, vocationId, world, level, isCurrentPlayer, points);
			}
		}

		uint8_t unknown1 = msg.getU8();
		uint8_t unknown2 = msg.getU8();
		uint8_t unknown3 = msg.getU8();
		uint32_t lastUpdate = msg.getU32();

		if (printLog) {
			GreenLog log;
			log.out << std::format("--- unknown1: 0x{:02X}, unknown2: 0x{:02X}, unknown3: 0x{:02X}, lastUpdate: {}", unknown1,
			                       unknown2, unknown3, lastUpdate);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCreatePrivateChannel(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t channelId = msg.getU16();
		std::string channelName = msg.getString();
		uint16_t userCount = msg.getU16();

		std::string ownerName;
		if (userCount > 0) {
			ownerName = msg.getString();
		}

		uint16_t invitedCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- channelId: {}, name: '{}', owner: '{}', invited: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), channelId,
			                       channelName, ownerName, invitedCount);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendClosePrivate(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t channelId = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- channelId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), channelId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendTextMessage(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t messageMode = msg.getU8();

		Position pos{0, 0, 0};
		uint64_t value = 0;
		uint8_t color = 0;
		std::string text;

		// Para modos de dano: armazena tanto dano fisico quanto magico
		uint32_t physicalDamage = 0;
		uint8_t physicalColor = 0;
		uint32_t magicDamage = 0;
		uint8_t magicColor = 0;

		// Parsing especifico por modo
		switch (messageMode) {
		case 23:  // MESSAGE_DAMAGE_DEALT
		case 24:  // MESSAGE_DAMAGE_RECEIVED
		case 27:  // MESSAGE_DAMAGE_OTHERS
			pos = msg.getPosition();
			physicalDamage = msg.getU32();
			physicalColor = msg.getU8();
			magicDamage = msg.getU32();
			magicColor = msg.getU8();
			text = msg.getString();

			if (printLog) {
				GreenLog log;
				log.out << std::format(
				    "[SERVER] Opcode: 0x{:02X} ({}) - {}"
				    "\n--- mode: {} (DAMAGE), pos: ({},{},{}), physical: {}(color:{}), magic: {}(color:{}), text: '{}'",
				    msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), messageMode, pos.x, pos.y,
				    pos.z, physicalDamage, physicalColor, magicDamage, magicColor, text.substr(0, 50));
			}
			return;

		case 25:  // MESSAGE_HEALED
		//case 43: // MESSAGE_MANA
		case 28:  // MESSAGE_HEALED_OTHERS
			pos = msg.getPosition();
			value = msg.getU32();
			color = msg.getU8();
			text = msg.getString();
			break;

		case 26:  // MESSAGE_EXPERIENCE
		case 29:  // MESSAGE_EXPERIENCE_OTHERS
			// Referencia: otclient/src/client/protocolgameparse.cpp:2909 (parseTextMessage MessageExp)
			// value: U64 em version >= 1332 (GameForgeConvergence era), U32 legacy
			pos = msg.getPosition();
			if (static_cast<uint16_t>(msg.getProtocolVersion()) >= 1332) {
				value = msg.getU64();
			} else {
				value = msg.getU32();
			}
			color = msg.getU8();
			text = msg.getString();
			break;

		case 33:  // MESSAGE_GUILD
		case 34:  // MESSAGE_PARTY_MANAGEMENT
		case 35:  // MESSAGE_PARTY
		{
			const uint16_t channelId = msg.getU16();  // channel id
			text = msg.getString();
			if (printLog) {
				GreenLog log;
				log.out << std::format("--- channelId: {}, text: '{}'", channelId, text.substr(0, 100));
			}
			break;
		}

		default:
			// Caso padrao - apenas ler texto
			text = msg.getString();
			break;
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- mode: {}, pos: ({},{},{}), value: {}, color: {}, text: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), messageMode,
			                       pos.x, pos.y, pos.z, value, color, text.substr(0, 100));
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCancelWalk(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t direction = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- direction: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), direction);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendWalkWait(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t millis = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- wait: {}ms",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), millis);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendUnjustifiedStats(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t killsDay = msg.getU8();
		uint8_t killsDayRemaining = msg.getU8();
		uint8_t killsWeek = msg.getU8();
		uint8_t killsWeekRemaining = msg.getU8();
		uint8_t killsMonth = msg.getU8();
		uint8_t killsMonthRemaining = msg.getU8();
		uint8_t skullTime = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- day: {}/{}, week: {}/{}, month: {}/{}, skullTime: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), killsDay,
			                       killsDayRemaining, killsWeek, killsWeekRemaining, killsMonth, killsMonthRemaining,
			                       skullTime);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendPvpSituations(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t openPvpSituations = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- openSituations: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       openPvpSituations);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendBestiaryRefreshTracker(NetworkMessage& msg, bool printLog = true) {
	try {
		const bool isBoss = msg.getBool();
		const uint8_t trackerSize = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- isBoss: {}, trackerSize: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       isBoss ? "true" : "false", trackerSize);
		}

		for (auto i = 0; i < trackerSize; ++i) {
			const uint16_t raceId = msg.getU16();
			const uint32_t killCount = msg.getU32();

			const uint16_t firstUnlock = msg.getU16();
			const uint16_t secondUnlock = msg.getU16();
			const uint16_t lastUnlock = msg.getU16();

			const uint8_t status = msg.getU8();

			std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);

			// Tracker capture
			ttrace::web::captureBestiaryEvent(
			    {raceId, creatureName, killCount, firstUnlock, secondUnlock, lastUnlock, status, isBoss});

			if (printLog) {
				GreenLog log;
				log.out << std::format(
				    "- raceId: {} ({}), killCount: {}, firstUnlock: {}, secondUnlock: {}, lastUnlock: {}, status: {}", raceId,
				    creatureName, killCount, firstUnlock, secondUnlock, lastUnlock, status);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendSoulSealsWindow(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint16_t masteredCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- masteredCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       masteredCount);
		}

		for (uint16_t i = 0; i < masteredCount; ++i) {
			const uint16_t raceId = msg.getU16();

			if (printLog) {
				std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);
				GreenLog log;
				log.out << std::format("--- [{}] raceId: {} ({})", i + 1, raceId, creatureName);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendTaskHuntingData(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t slotId = msg.getU8();
		const uint8_t state = msg.getU8();

		auto readCreatureList = [&](uint16_t count) {
			for (auto i = 0; i < count; ++i) {
				const uint16_t raceId = msg.getU16();
				const uint8_t isUnlocked = msg.getU8();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    [Creature {}] raceId: {}, unlocked: {}", i, raceId, isUnlocked);
				}
			}
		};

		switch (state) {
		case 0: {                                    // Locked
			const uint8_t slotUnlocked = msg.getU8();  // 0 = not purchased, 1 = available
			if (printLog) {
				GreenLog log;
				log.out << std::format("    slotUnlocked: {}", slotUnlocked);
			}
			break;
		}
		case 1:  // Inactive
			break;
		case 2: {  // Selection (random list)
			const uint16_t raceCount = msg.getU16();
			readCreatureList(raceCount);
			break;
		}
		case 3: {  // List selection (full list)
			const uint16_t raceCount = msg.getU16();
			readCreatureList(raceCount);
			break;
		}
		case 4: {  // Active
			const uint16_t raceId = msg.getU16();
			const uint8_t isUpgraded = msg.getU8();
			const uint16_t requiredKills = msg.getU16();
			const uint16_t currentKills = msg.getU16();
			const uint8_t stars = msg.getU8();
			if (printLog) {
				GreenLog log;
				log.out << std::format("    raceId: {}, upgraded: {}, kills: {}/{}, stars: {}", raceId, isUpgraded,
				                       currentKills, requiredKills, stars);
			}
			break;
		}
		case 5: {  // Completed
			// Referencia: otclient/src/client/protocolgameparse.cpp:4388 (parseTaskHuntingData PREY_TASK_STATE_COMPLETED)
			// Em version >= 1285 ha um byte extra 'rarity' apos currentKills
			const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());
			const uint16_t raceId = msg.getU16();
			const uint8_t isUpgraded = msg.getU8();
			const uint16_t requiredKills = msg.getU16();
			const uint16_t currentKills = msg.getU16();
			uint8_t rarity = 0;
			if (protocolVersion >= 1285) {
				rarity = msg.getU8();
			}
			if (printLog) {
				GreenLog log;
				log.out << std::format("    raceId: {}, upgraded: {}, kills: {}/{}, rarity: {}", raceId, isUpgraded,
				                       currentKills, requiredKills, rarity);
			}
			break;
		}
		default:
			throw std::runtime_error(
			    std::format("Unknown prey/hunting slot state: {} (0x{:02X}) for slot {} - cannot determine packet length",
			                static_cast<unsigned>(state), state, slotId));
		}

		const uint32_t nextFreeRoll = msg.getU32();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- slot: {}, state: {}, nextFreeRoll: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), slotId,
			                       state, nextFreeRoll);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_BOSSTIARY_COOLDOWN_TIMER // 0xBD // 189 // REVISION 1511
void serverSendBosstiraryCooldownTimer(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t bossesCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- bossesCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), bossesCount);
		}

		for (auto i = 0; i < bossesCount; ++i) {
			const uint32_t bossRaceId = msg.getU32();
			const uint64_t sendTimer = msg.getU64();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- [{}] bossRaceId: {}, sendTimer: [{}] ", i + 1, bossRaceId, sendTimer);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_FLOOR_CHANGE_UP // 0xBE // 190 // REVISION 1511
// [SYNC] extractGetFloorChangeUp
void serverSendFloorChangeUp(NetworkMessage& msg, bool printLog = true) {
	try {
		Position pos = g_centralPosition;
		--pos.z;

		int skip = 0;
		if (pos.z == MAP_INIT_SURFACE_LAYER) {
			for (auto i = MAP_INIT_SURFACE_LAYER - MAP_LAYER_VIEW_LIMIT; i >= 0; --i) {
				skip = getFloorDescription(msg, pos.x - MAP_RANGE_LEFT, pos.y - MAP_RANGE_TOP, i, MAP_WIDTH, MAP_HEIGHT, 8 - i,
				                           skip);
			}
		} else if (pos.z > MAP_INIT_SURFACE_LAYER) {
			getFloorDescription(msg, pos.x - MAP_RANGE_LEFT, pos.y - MAP_RANGE_TOP, pos.z - MAP_LAYER_VIEW_LIMIT, MAP_WIDTH,
			                    MAP_HEIGHT, 3, skip);
		}

		Position newPos = pos;
		++newPos.x;
		++newPos.y;

		g_centralPosition = pos;

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n---New Position = ({}, {}, {})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), newPos.x,
			                       newPos.y, newPos.z);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_FLOOR_CHANGE_DOWN // 0xBF // 191 // REVISION 1511
// [SYNC] extractGetFloorChangeDown
void serverSendFloorChangeDown(NetworkMessage& msg, bool printLog = true) {
	try {
		Position pos = g_centralPosition;
		++pos.z;

		int skip = 0;
		if (pos.z == MAP_LAYER_VIEW_LIMIT) {
			int j;
			int i;
			for (i = pos.z, j = -1; i <= pos.z + MAP_LAYER_VIEW_LIMIT; ++i, --j) {
				skip = getFloorDescription(msg, pos.x - MAP_RANGE_LEFT, pos.y - MAP_RANGE_TOP, i, MAP_WIDTH, MAP_HEIGHT, j,
				                           skip);
			}
		} else if (pos.z > MAP_LAYER_VIEW_LIMIT && pos.z < MAP_MAX_LAYERS) {
			getFloorDescription(msg, pos.x - MAP_RANGE_LEFT, pos.y - MAP_RANGE_TOP, pos.z + MAP_LAYER_VIEW_LIMIT, MAP_WIDTH,
			                    MAP_HEIGHT, -3, skip);
		}

		Position newPos = pos;
		--newPos.x;
		--newPos.y;

		g_centralPosition = pos;

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n---New Position = ({}, {}, {})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), newPos.x,
			                       newPos.y, newPos.z);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_LOOT_CONTAINERS // 0xC0 // 192
// Referencia: otclient/src/client/protocolgameparse.cpp:4410 (parseLootContainers)
// Layout:
//   U8 quickLootFallbackToMainContainer
//   U8 containersCount
//   por container:
//     U8 objectCategory
//     U16 lootContainerId
//     se version >= 1332: U16 obtainerContainerId (GameForgeConvergence era)
void serverSendLootContainers(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		const bool quickLootFallbackToMainContainer = msg.getBool();
		const uint8_t quickLootSize = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- quickLootFallbackToMainContainer: {}, quickLootSize: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       quickLootFallbackToMainContainer ? "true" : "false", quickLootSize);
		}

		for (auto i = 0; i < quickLootSize; ++i) {
			const uint8_t objectCategory = msg.getU8();
			const uint16_t containerId = msg.getU16();
			uint16_t obtainId = 0;
			if (protocolVersion >= 1332) {
				obtainId = msg.getU16();
			}

			if (printLog) {
				GreenLog log;
				log.out << std::format("- [{}] objectCategory: {}, containerId: {}, obtainId: {}", i + 1, objectCategory,
				                       containerId, obtainId);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendMonkStatus(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t action = msg.getU8();
		uint8_t value = msg.getU8();
		if (action == 0) {  // Harmony
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- HARMONY ACTION, value: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action,
				                       value);
			}

		} else if (action == 1) {  // Serene
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- SERENE ACTION, value: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action,
				                       value);
			}

		} else if (action == 2) {  // Virtue
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- VIRTUE ACTION, value: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action,
				                       value);
			}

		} else {
			if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
				YellowLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- UNKNOWN ACTION, value: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), action,
				                       value);
			}
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_MONSTER_PODIUM_WINDOW // 0xC2 // 194
void serverSendMonsterPodiumWindow(NetworkMessage& msg, bool printLog = true) {
	try {
		// Outfit do boss selecionado no podio
		const uint16_t bossLookType = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- bossLookType: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       bossLookType);
		}

		if (bossLookType > 0) {
			const uint8_t lookHead = msg.getU8();
			const uint8_t lookBody = msg.getU8();
			const uint8_t lookLegs = msg.getU8();
			const uint8_t lookFeet = msg.getU8();
			const uint8_t lookAddons = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- bossOutfit: head={}, body={}, legs={}, feet={}, addons={}", lookHead, lookBody,
				                       lookLegs, lookFeet, lookAddons);
			}
		} else {
			const uint16_t secondLookType = msg.getU16();  // sempre 0
			if (printLog) {
				GreenLog log;
				log.out << std::format("--- no boss selected (secondLookType: {})", secondLookType);
			}
		}

		const uint16_t unknownListSize = msg.getU16();  // sempre 0
		if (printLog && unknownListSize > 0) {
			GreenLog log;
			log.out << std::format("--- unknownListSize: {}", unknownListSize);
		}

		const uint8_t isBossPodium = msg.getU8();  // 1 = Podium of Vigour (bosstiary), 0 = Podium of Tenacity (bestiary)

		if (printLog) {
			GreenLog log;
			log.out << std::format("--- isBossPodium: {} ({})", isBossPodium, isBossPodium ? "BOSSTIARY" : "BESTIARY");
		}

		// Lista de monstros/bosses desbloqueados
		const uint16_t monstersCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("--- unlockedMonstersCount: {}", monstersCount);
		}

		for (uint16_t i = 0; i < monstersCount; ++i) {
			const uint16_t raceId = msg.getU16();

			if (isBossPodium) {
				// Bosses incluem nome e outfit
				const std::string bossName = msg.getString();
				const uint16_t lookType = msg.getU16();

				if (lookType > 0) {
					const uint8_t head = msg.getU8();
					const uint8_t body = msg.getU8();
					const uint8_t legs = msg.getU8();
					const uint8_t feet = msg.getU8();
					const uint8_t addons = msg.getU8();

					if (printLog) {
						GreenLog log;
						log.out << std::format("--- [{}] raceId: {}, name: '{}', lookType: {}, colors: ({},{},{},{}), addons: {}",
						                       i + 1, raceId, bossName, lookType, head, body, legs, feet, addons);
					}
				} else {
					const uint16_t lookTypeEx = msg.getU16();

					if (printLog) {
						GreenLog log;
						log.out << std::format("--- [{}] raceId: {}, name: '{}', lookTypeEx: {}", i + 1, raceId, bossName,
						                       lookTypeEx);
					}
				}
			} else {
				// Bestiary apenas inclui raceId
				if (printLog) {
					std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);
					GreenLog log;
					log.out << std::format("--- [{}] raceId: {} ({})", i + 1, raceId, creatureName);
				}
			}
		}

		// Dados do podio
		Position pos = msg.getPosition();
		const uint16_t itemId = msg.getU16();
		const uint8_t stackPos = msg.getU8();
		const uint8_t podiumVisible = msg.getU8();
		const uint8_t bossSelected = msg.getU8();
		const uint8_t lookDirection = msg.getU8();

		if (printLog) {
			auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
			std::string itemNameDatabase = db.getItemName(itemId);

			const char* dirName = "UNKNOWN";
			switch (lookDirection) {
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

			GreenLog log;
			log.out << std::format("--- pos: ({},{},{}) itemId: {} (itemNameDatabase: '{}') stackPos: {}"
			                       "\n--- podiumVisible: {}, bossSelected: {}, direction: {} ({})",
			                       pos.x, pos.y, pos.z, itemId, itemNameDatabase, stackPos, podiumVisible, bossSelected,
			                       lookDirection, dirName);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCyclopediaHouseAuction(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint32_t houseId = msg.getU32();
		const uint8_t auctionType = msg.getU8();  // HouseAuctionType enum
		uint8_t bidResult = 0;
		if (auctionType == 1) {     // bid success
			bidResult = msg.getU8();  // bid result code (0 = ok)
		}
		const uint8_t index = msg.getU8();  // action index

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- houseId: {}, auctionType: {}, bidResult: {}, index: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), houseId,
			                       auctionType, bidResult, index);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendWeaponProficiencyInfo(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint16_t itemId = msg.getU16();
		const uint32_t proficiencyExperience = msg.getU32();
		const uint8_t activePerksSize = msg.getU8();

		if (printLog) {
			auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
			std::string itemNameDatabase = db.getItemName(itemId);

			GreenLog log;
			log.out << std::format(
			    "[SERVER] Opcode: 0x{:02X} ({}) - {}"
			    "\n--- itemId: {} (itemNameDatabase: '{}'), proficiencyExperience: {}, activePerksSize: {}",
			    msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemId, itemNameDatabase,
			    proficiencyExperience, activePerksSize);
		}

		for (auto i = 0; i < activePerksSize; ++i) {
			const uint8_t perkLevel = msg.getU8();
			const uint8_t perkPosition = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- [{}] perkLevel: {}, perkPosition: {}", i + 1, perkLevel, perkPosition);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_CYCLOPEDIA_HOUSES_INFO // 0xC6 // 198 // REVISION 1511
void serverSendCyclopediaHousesInfo(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t houseClientId = msg.getU32();
		uint8_t worldHousesOwned = msg.getU8();    // 0
		uint8_t regularHousesOwned = msg.getU8();  // accountHouseCount
		uint8_t guildHousesOwned = msg.getU8();
		uint8_t maxRegularHousesPerAccount = msg.getU8();   // 3
		uint8_t maxRegularHousesPerAccount2 = msg.getU8();  // 3
		uint8_t maxGuildHallPerAccount = msg.getU8();       // 1
		uint8_t hasOwnedHouseData = msg.getU8();            // bool flag

		uint32_t houseClientId2 = 0;
		// Tanto Canary quanto CipSoft mandam um u32 extra com o id da casa
		// possuida — apenas quando hasOwnedHouseData != 0. Ler
		// incondicionalmente causa drift de 4 bytes em chars sem casa.
		const bool serverHasHouseExtra = (OPENTIBIASERVER_TYPE == "CANARY" || OPENTIBIASERVER_TYPE == "CIPSOFT");
		if (serverHasHouseExtra && hasOwnedHouseData != 0) {
			houseClientId2 = msg.getU32();  // id da casa que o jogador possui
		}

		const uint16_t housesList = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format(
			    "[SERVER] Opcode: 0x{:02X} ({}) - {}"
			    "\n--- houseClientId: {}, worldHousesOwned: {}, regularHousesOwned: {}, guildHousesOwned: {}, "
			    "\n--- maxRegularHousesPerAccount: {}, maxRegularHousesPerAccount2: {}, maxGuildHallPerAccount: {}, "
			    "\n--- hasOwnedHouseData: {}, houseClientId2: {}, houses: {}",
			    msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), houseClientId, worldHousesOwned,
			    regularHousesOwned, guildHousesOwned, maxRegularHousesPerAccount, maxRegularHousesPerAccount2,
			    maxGuildHallPerAccount, hasOwnedHouseData, houseClientId2, housesList);
		}

		for (auto i = 0; i < housesList; ++i) {
			uint32_t houseClientIdList = msg.getU32();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- [{}] houseClientIdList: {}", i + 1, houseClientIdList);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCyclopediaHouseList(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint16_t housesCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- housesCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), housesCount);
		}

		for (auto i = 0; i < housesCount; ++i) {
			const uint32_t clientId = msg.getU32();
			const uint8_t renovationType = msg.getU8();
			const uint8_t state = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("  [House {}] clientId: {}, renovation: {}, state: {}", i, clientId, renovationType,
				                       state);
			}

			switch (state) {
			case 0: {  // Available
				const std::string bidderName = msg.getString();
				const bool isBidder = msg.getBool();
				const uint8_t disableIndex = msg.getU8();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    bidder: '{}', isBidder: {}, disableIndex: {}", bidderName, isBidder,
					                       disableIndex);
				}
				if (!bidderName.empty()) {
					const uint32_t bidEndDate = msg.getU32();
					const uint64_t highestBid = msg.getU64();
					if (printLog) {
						GreenLog log;
						log.out << std::format("    bidEndDate: {}, highestBid: {}", bidEndDate, highestBid);
					}
					if (isBidder) {
						const uint64_t bidHolderLimit = msg.getU64();
						if (printLog) {
							GreenLog log;
							log.out << std::format("    bidHolderLimit: {}", bidHolderLimit);
						}
					}
				}
				break;
			}
			case 1: {  // Rented
				const std::string ownerName = msg.getString();
				const uint32_t paidUntil = msg.getU32();
				const bool isRented = msg.getBool();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    owner: '{}', paidUntil: {}, isOwner: {}", ownerName, paidUntil, isRented);
				}
				if (isRented) {
					const uint8_t unknown1 = msg.getU8();
					const uint8_t unknown2 = msg.getU8();
					if (printLog) {
						GreenLog log;
						log.out << std::format("    unknown1: {}, unknown2: {}", unknown1, unknown2);
					}
				}
				break;
			}
			case 2: {  // Transfer
				const std::string ownerName = msg.getString();
				const uint32_t paidUntil = msg.getU32();
				const bool isOwner = msg.getBool();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    owner: '{}', paidUntil: {}, isOwner: {}", ownerName, paidUntil, isOwner);
				}
				if (isOwner) {
					const uint8_t unknown1 = msg.getU8();
					const uint8_t unknown2 = msg.getU8();
					if (printLog) {
						GreenLog log;
						log.out << std::format("    unknown1: {}, unknown2: {}", unknown1, unknown2);
					}
				}
				const uint32_t bidEndDate = msg.getU32();
				const std::string transferTarget = msg.getString();
				const uint8_t unknown3 = msg.getU8();
				const uint64_t internalBid = msg.getU64();
				const bool isNewOwner = msg.getBool();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    bidEndDate: {}, target: '{}', unknown3: {}, bid: {}, isNewOwner: {}", bidEndDate,
					                       transferTarget, unknown3, internalBid, isNewOwner);
				}
				if (isNewOwner) {
					const uint8_t acceptTransferError = msg.getU8();
					const uint8_t rejectTransferError = msg.getU8();
					if (printLog) {
						GreenLog log;
						log.out << std::format("    acceptError: {}, rejectError: {}", acceptTransferError, rejectTransferError);
					}
				}
				if (isOwner) {
					const uint8_t cancelTransferError = msg.getU8();
					if (printLog) {
						GreenLog log;
						log.out << std::format("    cancelError: {}", cancelTransferError);
					}
				}
				break;
			}
			case 3: {  // MoveOut
				const std::string ownerName = msg.getString();
				const uint32_t paidUntil = msg.getU32();
				const bool isOwner = msg.getBool();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    owner: '{}', paidUntil: {}, isOwner: {}", ownerName, paidUntil, isOwner);
				}
				if (isOwner) {
					const uint8_t unknown1 = msg.getU8();
					const uint8_t unknown2 = msg.getU8();
					const uint32_t moveOutDate = msg.getU32();
					const uint8_t unknown3 = msg.getU8();
					if (printLog) {
						GreenLog log;
						log.out << std::format("    unknown1: {}, unknown2: {}, moveOutDate: {}, unknown3: {}", unknown1, unknown2,
						                       moveOutDate, unknown3);
					}
				} else {
					const uint32_t moveOutDate = msg.getU32();
					if (printLog) {
						GreenLog log;
						log.out << std::format("    moveOutDate: {}", moveOutDate);
					}
				}
				break;
			}
			default:
				break;
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendChooseOutfit(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint16_t outfitLookType = getOutfit(msg);

		// Canary: AddOutfit grava mount (+4 cores se != 0) e, em OTCR, asa/aura/efeito/shader;
		// so depois vem as 4 cores da montaria quando lookMount == 0.
		const uint16_t mountLookType = getMount(msg);
		ttrace::protocol::otcr::readOutfitExtras(msg);
		if (mountLookType == 0) {
			msg.getU8();  // lookMountHead
			msg.getU8();  // lookMountBody
			msg.getU8();  // lookMountLegs
			msg.getU8();  // lookMountFeet
		}
		const uint16_t familiarLookType = getFamiliar(msg);

		uint16_t outfitCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- outfitLookType: {}, mountLookType: {}, familiarLookType: {}, outfitCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       outfitLookType, mountLookType, familiarLookType, outfitCount);
		}

		for (auto i = 0; i < outfitCount; ++i) {
			uint16_t playerOutfitLookType = msg.getU16();
			std::string outfitName = msg.getString();
			uint8_t outfitAddons = msg.getU8();
			uint8_t outfitMode = msg.getU8();  // 0 = normal, 1 = store, 2 = golden, 3 = royal
			if (outfitMode == 1) {
				const uint32_t storeOfferId = msg.getU32();  // store offer id
				if (printLog) {
					GreenLog log;
					log.out << std::format("      storeOfferId: {}", storeOfferId);
				}
			}

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- playerOutfitLookType: {}, outfitName: {}, outfitAddons: {}, outfitMode: {}",
				                       playerOutfitLookType, outfitName, outfitAddons, outfitMode);
			}
		}

		uint16_t mountCount = msg.getU16();

		for (auto i = 0; i < mountCount; ++i) {
			uint16_t playerMountLookType = msg.getU16();
			std::string mountName = msg.getString();
			uint8_t mountMode = msg.getU8();  // 0 = normal, 1 = store
			if (mountMode == 1) {
				const uint32_t storeOfferId = msg.getU32();  // store offer id
				if (printLog) {
					GreenLog log;
					log.out << std::format("      storeOfferId: {}", storeOfferId);
				}
			}

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- playerMountLookType: {}, mountName: {}, mountMode: {}", playerMountLookType,
				                       mountName, mountMode);
			}
		}

		uint16_t familiarCount = msg.getU16();

		for (auto i = 0; i < familiarCount; ++i) {
			uint16_t playerFamiliarLookType = msg.getU16();
			std::string familiarName = msg.getString();
			uint8_t familiarMode = msg.getU8();  // 0 = normal, 1 = store
			if (familiarMode == 1) {
				const uint32_t storeOfferId = msg.getU32();  // store offer id
				if (printLog) {
					GreenLog log;
					log.out << std::format("      storeOfferId: {}", storeOfferId);
				}
			}

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- playerFamiliarLookType: {}, familiarName: {}, familiarMode: {}",
				                       playerFamiliarLookType, familiarName, familiarMode);
			}
		}

		uint8_t outfitWindowType = msg.getU8();
		if (outfitWindowType == 0) {  // SelectOutfit

			uint8_t isMounted = msg.getBool();
			uint8_t isRandomMounted = msg.getBool();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- outfitWindowType: {}, isMounted: {}, isRandomMounted: {}", outfitWindowType,
				                       isMounted ? "true" : "false", isRandomMounted ? "true" : "false");
			}

			// OTCR: listas de asas, auras, efeitos e shaders (feature 118)
			const auto otcrLists = ttrace::protocol::otcr::readOutfitWindowLists(msg);
			if (printLog && ttrace::protocol::otcr::enabled(
			                    ttrace::protocol::enums::OTClientFeature::OTC_GameWingsAurasEffectsShader)) {
				GreenLog log;
				log.out << std::format("--- [OTCR] wings: {}, auras: {}, effects: {}, shaders: {}", otcrLists.wings.size(),
				                       otcrLists.auras.size(), otcrLists.effects.size(), otcrLists.shaders.size());
			}

		} else if (outfitWindowType == 3) {  // TryHirelingDress

			uint16_t size = msg.getU16();
			for (auto i = 0; i < size; ++i) {
				uint16_t femaleLooktype = msg.getU16();
				uint16_t maleLooktype = msg.getU16();

				if (printLog) {
					GreenLog log;
					log.out << std::format("--- [{}] outfitWindowType: {}, femaleLooktype: {}, maleLooktype: {}", i + 1,
					                       outfitWindowType, femaleLooktype, maleLooktype);
				}
			}

		} else if (outfitWindowType == 5) {  // TryPodium

			uint8_t isMounted = msg.getBool();
			uint16_t podiumReserved = msg.getU16();  // always 0 (reserved)
			Position position = msg.getPosition();
			uint16_t itemId = msg.getU16();
			uint8_t stackPos = msg.getU8();
			uint8_t isVisible = msg.getBool();
			uint8_t isOutfit = msg.getBool();
			uint8_t direction = msg.getU8();

			if (printLog) {
				auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
				std::string itemNameDatabase = db.getItemName(itemId);

				GreenLog log;
				log.out << std::format(
				    "--- outfitWindowType: {}, isMounted: {}, podiumReserved: {}, position: ({}, {}, {}),"
				    "\n--- itemId: {} (itemNameDatabase: '{}'), stackPos: {}, isVisible: {}, isOutfit: {}, direction: {}",
				    outfitWindowType, isMounted, podiumReserved, position.x, position.y, position.z, itemId, itemNameDatabase,
				    stackPos, isVisible, isOutfit, direction);
			}

		} else {
			throw std::runtime_error(std::format("Unknown outfitWindowType: {} (0x{:02X}) - cannot determine packet length",
			                                     static_cast<unsigned>(outfitWindowType), outfitWindowType));
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendUpdateExivaSettings(NetworkMessage& msg, bool printLog = true) {
	try {
		const bool allowAllCharactersToExiva = msg.getBool();
		const bool allowMyGuildMembersToExiva = msg.getBool();
		const bool allowMyPartyMembersToExiva = msg.getBool();
		const bool allowMyVipsToExiva = msg.getBool();
		const bool allowCharacterWhitelistToExiva = msg.getBool();
		const bool allowGuildWhitelistToExiva = msg.getBool();

		const uint16_t characterWhitelistSize = msg.getU16();
		std::vector<std::string> characterWhitelist;
		characterWhitelist.reserve(characterWhitelistSize);

		for (auto i = 0; i < characterWhitelistSize; ++i) {
			std::string name = msg.getString();
			characterWhitelist.emplace_back(std::move(name));
		}

		const uint16_t unknownUShort1 = msg.getU16();

		const uint16_t guildWhitelistSize = msg.getU16();
		std::vector<std::string> guildWhitelist;
		guildWhitelist.reserve(guildWhitelistSize);

		for (auto i = 0; i < guildWhitelistSize; ++i) {
			std::string name = msg.getString();
			guildWhitelist.emplace_back(std::move(name));
		}

		const uint16_t unknownUShort2 = msg.getU16();

		const std::string charListStr = joinQuoted(characterWhitelist);
		const std::string guildListStr = joinQuoted(guildWhitelist);

		if (printLog) {
			GreenLog log;
			log.out << std::format(
			    "[SERVER] Opcode: 0x{:02X} ({}) - {}"
			    "\n--- allowAllCharactersToExiva: {}, allowMyGuildMembersToExiva: {}, "
			    "\n--- allowMyPartyMembersToExiva: {}, allowMyVipsToExiva: {}, allowCharacterWhitelistToExiva: {}, "
			    "allowGuildWhitelistToExiva: '{}' "
			    "\n--- unknownUShort1: {}, unknownUShort2: {}, characterWhitelist: '{}', guildWhitelist: '{}'",
			    msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			    allowAllCharactersToExiva ? "true" : "false", allowMyGuildMembersToExiva ? "true" : "false",
			    allowMyPartyMembersToExiva ? "true" : "false", allowMyVipsToExiva ? "true" : "false",
			    allowCharacterWhitelistToExiva ? "true" : "false", allowGuildWhitelistToExiva ? "true" : "false",
			    unknownUShort1, unknownUShort2, charListStr, guildListStr);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendUpdateImpactTracker(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t analyzerType = msg.getU8();
		const auto analyzerOpt = magic_enum::enum_cast<ImpactAnalyzerType>(analyzerType);
		const std::string analyzerName = analyzerOpt ? std::string(magic_enum::enum_name(*analyzerOpt))
		                                             : std::format("UNKNOWN({})", analyzerType);

		const uint32_t amount = msg.getU32();

		uint8_t clientElement = 0;
		std::string clientElementName;
		std::string target;

		if (analyzerType == ImpactAnalyzerType::ANALYZER_DAMAGE_DEALT) {
			clientElement = msg.getU8();
			const auto elemOpt = magic_enum::enum_cast<CombatEnums>(clientElement);
			clientElementName = elemOpt ? std::string(magic_enum::enum_name(*elemOpt))
			                            : std::format("UNKNOWN({})", clientElement);
		} else if (analyzerType == ImpactAnalyzerType::ANALYZER_DAMAGE_RECEIVED) {
			clientElement = msg.getU8();
			const auto elemOpt = magic_enum::enum_cast<CombatEnums>(clientElement);
			clientElementName = elemOpt ? std::string(magic_enum::enum_name(*elemOpt))
			                            : std::format("UNKNOWN({})", clientElement);
			target = msg.getString();
		}

		ttrace::web::captureImpactEvent(analyzerType, amount, clientElement, target);

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- analyzer: {} ({}), amount: {}, element: {} ({}), target: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), analyzerName,
			                       analyzerType, amount, clientElementName, clientElement, target);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_SEND_ITEMS_PRICE // 0xCD // 205
// Referencia: otclient/src/client/protocolgameparse.cpp:4772 (parseItemsPrice)
// Layout:
//   U16 priceCount
//   por item:
//     U16 itemId
//     se version >= 1281:
//       se item.classification > 0: U8 tier
//       U64 price
//     senao:
//       U32 price
void serverSendItemsPrice(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		const uint16_t itemCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {} (tem bastante informacao dos valores dos items)"
			                       "\n--- itemCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemCount);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		bool printItemsValue = false;

		for (auto i = 0; i < itemCount; ++i) {
			const uint16_t itemId = msg.getU16();
			uint8_t tier = 0;
			uint64_t price = 0;

			if (protocolVersion >= 1281) {
				const uint8_t classification = db.getUpgradeClassification(itemId);
				if (classification > 0) {
					tier = msg.getU8();
				}
				price = msg.getU64();
			} else {
				price = msg.getU32();
			}

			std::string itemNameDatabase = db.getItemName(itemId);

			if (printLog && printItemsValue) {
				GreenLog log;
				log.out << std::format("- itemId: {} (itemNameDatabase: '{}'), tier: {}, price: {}", itemId, itemNameDatabase,
				                       tier, price);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendUpdateSupplyTracker(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint16_t itemId = msg.getU16();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		ttrace::web::captureSupplyEvent(itemId, itemNameDatabase);

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- itemId: {} (itemNameDatabase: '{}')",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemId,
			                       itemNameDatabase);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendUpdateLootTracker(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint16_t itemId = getItem(0, msg);
		const std::string itemName = msg.getString();

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		ttrace::web::captureLootEvent(itemId, itemName.empty() ? itemNameDatabase : itemName);

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- itemId: {} (itemNameDatabase: '{}'), itemName: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemId,
			                       itemNameDatabase, itemName);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendQuestTracker(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t unknown = msg.getU8();
		uint8_t remainingQuests = msg.getU8();
		uint8_t questCount = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- unknown {}, remainingQuests {}, quests: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), unknown,
			                       remainingQuests, questCount);
		}

		for (int i = 0; i < questCount; ++i) {
			uint16_t missionId = msg.getU16();
			uint16_t questId = msg.getU16();
			std::string questName = msg.getString();
			std::string missionName = msg.getString();
			std::string missionDesc = msg.getString();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- [{}] missionId: {}, questId: {}, questName: {}, missionName: {}, missionDesc: {}",
				                       i + 1, missionId, questId, questName, missionName, missionDesc);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendKillTracker(NetworkMessage& msg, bool printLog = true) {
	try {
		const std::string monsterName = msg.getString();
		const uint16_t outfitLooktype = getOutfit(msg);
		const uint8_t corpseSize = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- monsterName: '{}', outfitLooktype: {}, corpseSize: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), monsterName,
			                       outfitLooktype, corpseSize);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::vector<uint16_t> lootItemIds;

		for (int i = 0; i < corpseSize; ++i) {
			uint16_t itemId = getItem(0, msg);
			lootItemIds.push_back(itemId);

			if (printLog) {
				std::string itemNameDatabase = db.getItemName(itemId);

				GreenLog log;
				log.out << std::format("- itemId: {} (itemNameDatabase: '{}')", itemId, itemNameDatabase);
			}
		}

		ttrace::web::captureKillEvent(monsterName, lootItemIds);

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendVipAdd(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t playerId = msg.getU32();
		std::string name = msg.getString();
		std::string description = msg.getString();
		uint32_t icon = msg.getU32();
		bool notifyLogin = msg.getBool();
		uint8_t status = msg.getU8();  // 0=offline, 1=online, 2=pending

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- playerId: {}, name: '{}', description: '{}', icon: {}, notifyLogin: {}, status: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), playerId,
			                       name, description, icon, notifyLogin ? "true" : "false", status);
		}

		uint8_t groupCount = msg.getU8();
		for (int i = 0; i < groupCount; ++i) {
			uint8_t groupId = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- [{}] groupId: {}", i + 1, groupId);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendVipState(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t playerId = msg.getU32();
		uint8_t status = msg.getU8();  // 0=offline, 1=online, 2=pending

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- playerId: {}, status: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), playerId,
			                       status);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendVipLogout(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t vipGroupSize = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- vipGroupSize: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       vipGroupSize);
		}

		for (auto i = 0; i < vipGroupSize; ++i) {
			uint8_t groupId = msg.getU8();
			std::string groupName = msg.getString();
			uint8_t canEditGroup = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- [{}] groupId: {}, groupName: '{}', canEdit: {}", i + 1, groupId, groupName,
				                       canEditGroup);
			}
		}

		uint8_t groupsAmountLeft = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("--- groupsAmountLeft: {}", groupsAmountLeft);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendBestiaryRaces(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t bestiaryClassesList = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- bestiaryClassesList: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       bestiaryClassesList);
		}

		for (int i = 0; i < bestiaryClassesList; ++i) {
			const std::string bestiaryClassName = msg.getString();
			uint16_t bestiaryClassRaces = msg.getU16();
			uint16_t isBestiaryClassRacesKnown = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("-- [{}] bestiaryClassName: '{}', bestiaryClassRaces: {}, isBestiaryClassRacesKnown: {}",
				                       i + 1, bestiaryClassName, bestiaryClassRaces, isBestiaryClassRacesKnown);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendBestiaryOverview(NetworkMessage& msg, bool printLog = true) {
	try {
		const std::string text = msg.getString();
		uint16_t raceSize = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- text: '{}', raceSize: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), text,
			                       raceSize);
		}

		for (auto i = 0; i < raceSize; ++i) {
			uint16_t raceId = msg.getU16();
			uint8_t progress = msg.getU8();
			uint8_t occurrence = 0;

			if (progress > 0) {
				occurrence = msg.getU8();
			}

			uint16_t animusMasteryBonus = msg.getU16();

			if (printLog) {
				std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);
				GreenLog log;
				log.out << std::format("- [{}] raceId: {} ({}), progress: {}, occurrence: {}, animusMasteryBonus: {}", i + 1,
				                       raceId, creatureName, progress, occurrence, animusMasteryBonus);
			}
		}

		uint16_t animusMasteryPoints = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("--- animusMasteryPoints: {}", animusMasteryPoints);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendBestiaryMonsterData(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint16_t raceId = msg.getU16();
		const std::string className = msg.getString();
		const uint8_t currentProgress = msg.getU8();
		const uint16_t animusMasteryBonus = msg.getU16();
		const uint16_t animusMasteryPoints = msg.getU16();

		const uint32_t killCounter = msg.getU32();

		const uint16_t bestiaryFirstUnlock = msg.getU16();
		const uint16_t bestiarySecondUnlock = msg.getU16();
		const uint16_t bestiaryToUnlock = msg.getU16();
		const uint8_t bestiaryStars = msg.getU8();
		const uint8_t bestiaryOccurrence = msg.getU8();

		uint8_t lootList = msg.getU8();

		if (printLog) {
			std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- raceId: {} ({}), className: '{}', currentProgress: {}"
			                       "\n--- animusMasteryBonus: {}, animusMasteryPoints: {}, killCounter: {}"
			                       "\n--- bestiaryFirstUnlock: {}, bestiarySecondUnlock: {}, bestiaryToUnlock: {}"
			                       "\n--- bestiaryStars: {}, bestiaryOccurrence: {}, lootList: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), raceId,
			                       creatureName, className, currentProgress, animusMasteryBonus, animusMasteryPoints,
			                       killCounter, bestiaryFirstUnlock, bestiarySecondUnlock, bestiaryToUnlock, bestiaryStars,
			                       bestiaryOccurrence, lootList);
		}

		for (int i = 0; i < lootList; ++i) {
			const uint16_t itemId = msg.getU16();
			const uint8_t lootDifficulty = msg.getU8();
			const uint8_t lootType = msg.getU8();  // 1 if special event - 0 if regular loot (?)

			if (itemId > 0) {
				const std::string lootName = msg.getString();
				const bool lootCount = msg.getBool();

				if (printLog) {
					GreenLog log;
					log.out << std::format("--- itemId: {}, lootDifficulty: {}, lootType: {}, lootName: '{}', lootCount: {}",
					                       itemId, lootDifficulty, lootType, lootName, lootCount);
				}

			} else {
				if (printLog) {
					GreenLog log;
					log.out << std::format("--- itemId: {}, lootDifficulty: {}, lootType: {}", itemId, lootDifficulty, lootType);
				}
			}
		}

		if (currentProgress > 1) {
			const uint16_t bestiaryCharmsPoints = msg.getU16();
			const uint8_t attackMode = msg.getU8();  // 1 = targetDistance / 2 = isHostile()
			const bool canUseSpells = msg.getBool();
			const uint32_t healthMax = msg.getU32();
			const uint32_t experience = msg.getU32();
			const uint16_t baseSpeed = msg.getU16();
			const uint16_t armor = msg.getU16();
			const double mitigation = msg.getDouble();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- bestiaryCharmsPoints: {}, attackMode: {}, canUseSpells: {}"
				                       "\n--- healthMax: {}, experience: {}, baseSpeed: {}"
				                       "\n--- armor: {}, mitigation: {}",
				                       bestiaryCharmsPoints, attackMode, canUseSpells ? "true" : "false", healthMax, experience,
				                       baseSpeed, armor, mitigation);
			}
		}

		if (currentProgress > 2) {
			const uint8_t elementsProtectionSize = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- elementsProtectionSize: {}", elementsProtectionSize);
			}

			for (int i = 0; i < elementsProtectionSize; ++i) {
				const uint8_t combatTypeIndex = msg.getU8();
				const uint16_t combatValue = msg.getU16();

				if (printLog) {
					GreenLog log;
					log.out << std::format("--- combatTypeIndex: {}, combatValue: {}", combatTypeIndex, combatValue);
				}
			}

			const uint16_t bestiaryLocationsSize = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- bestiaryLocationsSize: {}", bestiaryLocationsSize);
			}

			for (int i = 0; i < bestiaryLocationsSize; ++i) {
				const std::string bestiaryLocations = msg.getString();

				if (printLog) {
					GreenLog log;
					log.out << std::format("--- bestiaryLocations: '{}'", bestiaryLocations);
				}
			}
		}

		if (OPENTIBIASERVER_TYPE == "TFS") {
			if (currentProgress > 3) {
				const uint8_t unknown2U8 = msg.getU8();
				const uint8_t unknown3U8 = msg.getU8();

				if (printLog) {
					GreenLog log;
					log.out << std::format("--- unknown2U8: {}, unknown3U8: {}", unknown2U8, unknown3U8);
				}
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendBestiaryCharmsData(NetworkMessage& msg, bool printLog = true) {
	try {
		uint64_t resetAllCharmsCost = msg.getU64();
		uint32_t bestiaryCharmsList = 0;
		if (OPENTIBIASERVER_TYPE == "CIPSOFT") {
			bestiaryCharmsList = msg.getU32();
		} else if (OPENTIBIASERVER_TYPE == "CANARY") {
			bestiaryCharmsList = msg.getU8();
		} else {
			bestiaryCharmsList = msg.getU16();
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- resetAllCharmsCost: {}, bestiaryCharmsList: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       resetAllCharmsCost, bestiaryCharmsList);
		}

		for (uint32_t i = 0; i < bestiaryCharmsList; ++i) {
			uint8_t charmId = 0;
			if (OPENTIBIASERVER_TYPE == "CANARY" || OPENTIBIASERVER_TYPE == "CIPSOFT") {
				charmId = msg.getU8();
			}

			uint8_t charmTier = msg.getU8();  // 0 (locked), 1 (unlocked), 2 (first upgrade), 3 (second upgrade)
			uint8_t raceIdGreaterThanZero = msg.getU8();
			uint16_t raceId = 0;
			uint32_t removeCharmCost = 0;

			if (charmTier > 0) {
				if (raceIdGreaterThanZero > 0) {
					raceId = msg.getU16();
					removeCharmCost = msg.getU32();
				}
			}

			if (OPENTIBIASERVER_TYPE == "TFS") {
				charmId = msg.getU8();
			}

			if (printLog) {
				std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);
				GreenLog log;
				log.out << std::format(
				    "- [{}] charmId: {}, charmTier: {}, raceIdGreaterThanZero: {}, raceId: {} ({}), removeCharmCost: {}", i + 1,
				    charmId, charmTier, raceIdGreaterThanZero, raceId, creatureName, removeCharmCost);
			}
		}

		uint8_t availableCharmSlots = 0;
		if (OPENTIBIASERVER_TYPE == "CANARY") {
			availableCharmSlots = msg.getU8();
		}

		// CIPSOFT 15.x: pacote termina apos a lista de charms — sem selectableCreaturesList trailing
		uint16_t selectableCreaturesList = 0;
		if (OPENTIBIASERVER_TYPE != "CIPSOFT") {
			selectableCreaturesList = msg.getU16();
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format("--- availableCharmSlots: {}, selectableCreaturesList: {}", availableCharmSlots,
			                       selectableCreaturesList);
		}

		for (int i = 0; i < selectableCreaturesList; ++i) {
			if (OPENTIBIASERVER_TYPE == "CANARY") {
				uint32_t tmpRaceId = msg.getU32();

				if (printLog) {
					std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(
					    tmpRaceId);
					GreenLog log;
					log.out << std::format("- [{}] tmpRaceId: {} ({})", i + 1, tmpRaceId, creatureName);
				}

			} else if (OPENTIBIASERVER_TYPE == "TFS") {
				uint16_t raceId = msg.getU16();
				uint8_t showInMajorListState = msg.getU8();
				uint8_t showInMinorListState = msg.getU8();
				uint8_t monsterMinorState = 0;
				if (showInMinorListState == 1) {
					monsterMinorState = msg.getU8();
				}

				if (printLog) {
					std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);
					GreenLog log;
					log.out << std::format(
					    "- [{}] raceId: {} ({}), showInMajorListState: {}, showInMinorListState: {}, monsterMinorState: {}",
					    i + 1, raceId, creatureName, showInMajorListState, showInMinorListState, monsterMinorState);
				}
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendBestiaryEntryChanged(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t raceId = msg.getU16();

		if (printLog) {
			std::string creatureName = ttrace::extractor::AssetDataProvider::getInstance().getMonsterNameByRaceId(raceId);
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- raceId: {} ({})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), raceId,
			                       creatureName);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

namespace {

void skipCyclopediaAdditionalSkills(NetworkMessage& msg, uint16_t /*protocolVersion*/, bool printLog = true) {
	// 6 entradas: critChance, critDamage, lifeLeechChance, lifeLeechAmount, manaLeechChance, manaLeechAmount
	static const char* names[] = {"critChance",      "critDamage",      "lifeLeechChance",
	                              "lifeLeechAmount", "manaLeechChance", "manaLeechAmount"};
	for (int i = 0; i < 6; ++i) {
		const uint16_t value = msg.getU16();
		const uint16_t baseValue = msg.getU16();
		if (printLog) {
			GreenLog log;
			log.out << std::format("    [{}] {}: {} (base: {})", i, names[i], value, baseValue);
		}
	}
}

void skipCyclopediaForgeSkills(NetworkMessage& msg, uint16_t /*protocolVersion*/, bool printLog = true) {
	// 5 entradas: fatal, dodge, momentum, transcendence, draining
	static const char* names[] = {"fatal", "dodge", "momentum", "transcendence", "draining"};
	for (int i = 0; i < 5; ++i) {
		const uint16_t value = msg.getU16();
		const uint16_t baseValue = msg.getU16();
		if (printLog) {
			GreenLog log;
			log.out << std::format("    [{}] {}: {} (base: {})", i, names[i], value, baseValue);
		}
	}

	const uint32_t totalCapacity = msg.getU32();
	const uint32_t baseCapacity = msg.getU32();
	if (printLog) {
		GreenLog log;
		log.out << std::format("    capacity: {} (base: {})", totalCapacity, baseCapacity);
	}
}

void cyclopediaItemSummaryList(NetworkMessage& msg, uint16_t count, bool printLog = true) {
	auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

	for (auto i = 0; i < count; ++i) {
		const uint16_t itemId = msg.getU16();
		const ItemType& item = db.getItemDatabase(itemId);

		uint8_t tier = 0;

		if (item.upgradeClassification > 0) {
			tier = msg.getU8();
		}

		uint32_t amount = msg.getU32();

		std::string itemNameDatabase = db.getItemName(itemId);

		if (printLog) {
			GreenLog log;
			log.out << std::format(
			    "[cyclopediaItemSummaryList][{}] itemId: {} (itemNameDatabase: '{}'), tier: {}, amount: {}",
			    msg.getOpcodeName(), itemId, itemNameDatabase, tier, amount);
		}
	}
}

void addCyclopediaSkills(NetworkMessage& msg, int8_t skillId, uint16_t protocolVersion, bool printLog = true) {
	const double skillTotal = msg.getDouble();
	double flatBonus = 0;

	if ((skillId == SkillsEnums::SKILL_CRITICAL_HIT_DAMAGE || skillId == SkillsEnums::SKILL_CRITICAL_HIT_CHANCE) &&
	    protocolVersion >= 1510) {
		flatBonus = msg.getDouble();
	}

	const double skillEquipment = msg.getDouble();
	const double skillImbuement = msg.getDouble();
	const double skillWheel = msg.getDouble();

	double eventBonus = 0;
	double concoctionBonus = 0;

	if (skillId == SkillsEnums::SKILL_LIFE_LEECH_AMOUNT || skillId == SkillsEnums::SKILL_MANA_LEECH_AMOUNT) {
		eventBonus = msg.getDouble();
	} else if (skillId == SkillsEnums::SKILL_CRITICAL_HIT_CHANCE || skillId == SkillsEnums::SKILL_CRITICAL_HIT_DAMAGE) {
		concoctionBonus = msg.getDouble();
	}

	const auto opt = magic_enum::enum_cast<SkillsEnums>(skillId);
	const std::string_view skillsName = opt ? magic_enum::enum_name(*opt) : "UNKNOWN";

	if (printLog) {
		GreenLog log;
		log.out << std::format(
		    "[addCyclopediaSkills][{}] skillName: '{}', skillId: {}, skillTotal: {}, flatBonus: {}, skillEquipment: {}, "
		    "skillImbuement: {}, skillWheel: {}, eventBonus: {}, concoctionBonus: {}",
		    msg.getOpcodeName(), skillsName, skillId, skillTotal, flatBonus, skillEquipment, skillImbuement, skillWheel,
		    eventBonus, concoctionBonus);
	}
}

}  // namespace

// SERVER_CYCLOPEDIA_CHARACTER_INFO_DATA // 0xDA // 218
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 6262)  // Large parser/logging function; keep analysis enabled elsewhere.
#endif
void serverSendCyclopediaCharacterInfo(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint16_t protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		const uint8_t infoType = msg.getU8();

		const auto opt = magic_enum::enum_cast<CyclopediaCharacterInfoTypeEnums>(infoType);
		const std::string_view infoTypeName = opt ? magic_enum::enum_name(*opt) : "UNKNOWN";

		const uint8_t errorCode = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- infoTypeName: {} ({}), errorCode: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), infoTypeName,
			                       infoType, errorCode);
		}

		if (errorCode != 0) {
			if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
				if (errorCode == 2) {
					YellowLog yellowLog;
					yellowLog.out << std::format("--- playerID != characterID");
				} else {
					YellowLog yellowLog;
					yellowLog.out << std::format("--- errorCode: {}", errorCode);
				}
			}
			return;
		}

		switch (infoType) {
		case CyclopediaCharacterInfoTypeEnums::CYCLOPEDIA_INFO_BASE_INFORMATION: {
			const std::string characterName = msg.getString();
			const std::string vocation = msg.getString();
			const uint16_t level = msg.getU16();

			const uint16_t outfitLooktype = getOutfit(msg);
			ttrace::protocol::otcr::readOutfitExtras(msg);  // Canary AddOutfit(..., false) grava os extras OTCR mesmo sem mount

			// [recebe 1 do canary] Resumo da loja e titulos de personagem
			const uint8_t unknownAppearance = msg.getU8();

			const std::string currentTitle = msg.getString();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- Base info - characterName: '{}', vocation: '{}', level: {}, outfitLooktype: {}, "
				                       "appearanceFlag: {}, title: '{}'",
				                       characterName, vocation, level, outfitLooktype, unknownAppearance, currentTitle);
			}

			break;
		}
		case CyclopediaCharacterInfoTypeEnums::CYCLOPEDIA_INFO_GENERAL_STATS: {
			const uint64_t experience = msg.getU64();
			const uint16_t level = msg.getU16();

			double levelPercent = 0.0;

			if (protocolVersion >= 1512) {
				uint16_t levelPercentU16 = msg.getU16();
				levelPercent = levelPercentU16 / 100.0;
			} else {
				uint8_t levelPercentU8 = msg.getU8();
				levelPercent = levelPercentU8;
			}

			const uint16_t baseXpGain = msg.getU16();
			const uint16_t lowLevelBonus = msg.getU16();
			const uint16_t xpBoostPercent = msg.getU16();

			const uint16_t staminaExpBonus = msg.getU16();
			const uint16_t xpBoostTime = msg.getU16();
			const bool canBuyXpBoost = msg.getBool();

			const uint32_t health = msg.getU32();
			const uint32_t maxHealth = msg.getU32();
			const uint32_t mana = msg.getU32();
			const uint32_t maxMana = msg.getU32();
			const uint8_t soul = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- General stats - exp: {}, level: {} ({}%)"
				                       "\n--- baseXpGain: {}, lowLevelBonus: {}, xpBoostPercent: {}"
				                       "\n--- staminaExpBonus: {}, xpBoostTime: {}, canBuyXpBoost: {}"
				                       "\n--- HP: {}/{}, MANA: {}/{}, SOUL: {}",
				                       experience, level, levelPercent, baseXpGain, lowLevelBonus, xpBoostPercent,
				                       staminaExpBonus, xpBoostTime, canBuyXpBoost, health, maxHealth, mana, maxMana, soul);
			}

			const uint16_t staminaMinutes = msg.getU16();
			const uint16_t regenerationSeconds = msg.getU16();
			const uint16_t offlineTraining = msg.getU16();

			const uint16_t speed = msg.getU16();
			const uint16_t baseSpeed = msg.getU16();
			const uint32_t capacity = msg.getU32();
			const uint32_t baseCapacity = msg.getU32();
			const uint32_t freeCapacity = msg.getU32();

			if (printLog) {
				GreenLog log;
				log.out << std::format(
				    "--- General stats extras - staminaMinutes: {}, regeneration: {} seconds, offline training: {}"
				    "\n--- speed: {} baseSpeed: {}, capacity: {} baseCapacity: {}, freeCapacity: {}",
				    staminaMinutes, regenerationSeconds, offlineTraining, speed, baseSpeed, capacity, baseCapacity,
				    freeCapacity);
			}

			// Contagem de habilidades
			const uint8_t skillsCount = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- skillsCount: {}", skillsCount);
			}

			for (auto i = 0; i < skillsCount; ++i) {
				const uint8_t cyclopediaSkillId = msg.getU8();

				const uint16_t skillLevel = msg.getU16();
				const uint16_t BaseSkill = msg.getU16();
				const uint16_t loyaltySkill = msg.getU16();
				const uint16_t skillPercent = msg.getU16();

				const auto opt2 = magic_enum::enum_cast<CyclopediaSkillsEnums>(cyclopediaSkillId);
				const std::string_view skillsName = opt2 ? magic_enum::enum_name(*opt2) : "UNKNOWN";

				if (printLog) {
					GreenLog log;
					log.out << std::format(
					    "- {} - cyclopediaSkillId: {}, skillLevel: {}, BaseSkill: {}, loyaltySkill: {}, skillPercent: {}",
					    skillsName, cyclopediaSkillId, skillLevel, BaseSkill, loyaltySkill, skillPercent);
				}
			}

			const uint8_t combatCount = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- combatCount: {}", combatCount);
			}

			for (uint8_t i = 0; i < combatCount; ++i) {
				const uint8_t specializedMagicLevelElement = msg.getU8();
				const uint16_t specializedMagicLevelValue = msg.getU16();

				const auto opt3 = magic_enum::enum_cast<CombatEnums>(i);
				const std::string_view combatName = opt3 ? magic_enum::enum_name(*opt3) : "UNKNOWN";

				if (printLog) {
					GreenLog log;
					log.out << std::format("- {} - specializedMagicLevelElement: {}, specializedMagicLevelValue: {}", combatName,
					                       specializedMagicLevelElement, specializedMagicLevelValue);
				}
			}

			break;
		}
		case CyclopediaCharacterInfoTypeEnums::CYCLOPEDIA_INFO_COMBAT_STATS: {
			skipCyclopediaAdditionalSkills(msg, protocolVersion, printLog);
			skipCyclopediaForgeSkills(msg, protocolVersion, printLog);

			const uint16_t cleavePercent = msg.getU16();
			const uint16_t magicShieldFlat = msg.getU16();
			const uint16_t magicShieldPercent = msg.getU16();
			if (printLog) {
				GreenLog log;
				log.out << std::format("    cleave: {}, magicShieldFlat: {}, magicShieldPercent: {}", cleavePercent,
				                       magicShieldFlat, magicShieldPercent);
			}

			for (int i = 0; i < 5; ++i) {
				const uint16_t perfectShotDamage = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    perfectShot[range {}]: {}", i + 1, perfectShotDamage);
				}
			}

			const uint16_t damageReflection = msg.getU16();
			const uint8_t haveBlessings = msg.getU8();
			const uint8_t totalBlessings = msg.getU8();
			if (printLog) {
				GreenLog log;
				log.out << std::format("    damageReflection: {}, blessings: {}/{}", damageReflection, haveBlessings,
				                       totalBlessings);
			}

			const uint16_t weaponMaxHitChance = msg.getU16();
			const uint8_t weaponElement = msg.getU8();
			const uint8_t weaponElementDamage = msg.getU8();
			const uint8_t weaponElementType = msg.getU8();
			const uint16_t armor = msg.getU16();
			const uint16_t defense = msg.getU16();
			const double mitigation = msg.getDouble();

			const uint8_t combatCount = msg.getU8();
			for (auto i = 0; i < combatCount; ++i) {
				const uint8_t element = msg.getU8();
				const uint16_t modifier = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    [Combat {}] element: {}, modifier: {}", i, element, modifier);
				}
			}

			const uint8_t concoctionsCount = msg.getU8();
			for (auto i = 0; i < concoctionsCount; ++i) {
				const uint16_t concoctionId = msg.getU16();
				const uint16_t concoctionValue = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    [Concoction {}] id: {}, value: {}", i, concoctionId, concoctionValue);
				}
			}

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- Combat stats - weapon max hit: {}, element: {} (damage {}, type {}), "
				                       "armor: {}, defense: {}, mitigation: {:.3f}, blessings: {}, concoctions: {}",
				                       weaponMaxHitChance, weaponElement, weaponElementDamage, weaponElementType, armor,
				                       defense, mitigation, haveBlessings, concoctionsCount);
			}

			break;
		}
		case CyclopediaCharacterInfoTypeEnums::CYCLOPEDIA_INFO_RECENT_DEATHS: {
			const uint16_t page = msg.getU16();
			const uint16_t pages = msg.getU16();
			const uint16_t entries = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- Recent Deaths - page: {}, pages: {}, entries: {}", page, pages, entries);
			}

			for (auto i = 0; i < entries; ++i) {
				const uint32_t timestamp = msg.getU32();
				const std::string cause = msg.getString();

				if (printLog) {
					GreenLog log;
					log.out << std::format("- [{}] timestamp: {}, cause: {}", i + 1, timestamp, cause);
				}
			}

			break;
		}
		case CyclopediaCharacterInfoTypeEnums::CYCLOPEDIA_INFO_RECENT_PVP_KILLS: {
			const uint16_t page = msg.getU16();
			const uint16_t pages = msg.getU16();
			const uint16_t entriesSize = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- Recent PVP Kills - page: {}, pages: {}, entriesSize: {}", page, pages, entriesSize);
			}

			for (auto i = 0; i < entriesSize; ++i) {
				const uint32_t timestamp = msg.getU32();
				const std::string description = msg.getString();
				const uint8_t status = msg.getU8();

				if (printLog) {
					GreenLog log;
					log.out << std::format("- [{}] timestamp: {}, description: {}, status: {}", i + 1, timestamp, description,
					                       status);
				}
			}

			break;
		}
		case CyclopediaCharacterInfoTypeEnums::CYCLOPEDIA_INFO_ACHIEVEMENTS: {
			const uint16_t achievementsPoints = msg.getU16();
			const uint16_t achievementsSecretsUnlocked = msg.getU16();
			const uint16_t achievementsUnlockedList = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- Info Achievements - achievementsPoints: {}, achievementsSecretsUnlocked: {}, "
				                       "achievementsUnlockedList: {}",
				                       achievementsPoints, achievementsSecretsUnlocked, achievementsUnlockedList);
			}

			for (auto i = 0; i < achievementsUnlockedList; ++i) {
				const uint16_t achievementId = msg.getU16();
				const uint32_t timestamp = msg.getU32();
				const bool isAchievementSecret = msg.getBool();

				if (printLog) {
					GreenLog log;
					log.out << std::format("- [{}] achievementId: {}, timestamp: {}, isAchievementSecret: {}", i + 1,
					                       achievementId, timestamp, isAchievementSecret ? "true" : "false");
				}

				if (isAchievementSecret) {
					const std::string achievementName = msg.getString();
					const std::string achievementDescription = msg.getString();
					const uint8_t grade = msg.getU8();

					if (printLog) {
						GreenLog log;
						log.out << std::format("- [{}] achievementName: {}, achievementDescription: {}, grade: {}", i + 1,
						                       achievementName, achievementDescription, grade);
					}
				}
			}

			break;
		}
		case CyclopediaCharacterInfoTypeEnums::CYCLOPEDIA_INFO_ITEM_SUMMARY: {
			const uint16_t inventoryCount = msg.getU16();
			cyclopediaItemSummaryList(msg, inventoryCount);

			const uint16_t storeCount = msg.getU16();
			cyclopediaItemSummaryList(msg, storeCount);

			const uint16_t stashCount = msg.getU16();
			cyclopediaItemSummaryList(msg, stashCount);

			const uint16_t depotCount = msg.getU16();
			cyclopediaItemSummaryList(msg, depotCount);

			const uint16_t inboxCount = msg.getU16();
			cyclopediaItemSummaryList(msg, inboxCount);

			if (printLog) {
				GreenLog log;
				log.out << std::format(
				    "--- Item summary - inventoryCount {}, storeCount {}, stashCount {}, depotCount {}, inboxCount {}",
				    inventoryCount, storeCount, stashCount, depotCount, inboxCount);
			}

			break;
		}
		case CyclopediaCharacterInfoTypeEnums::CYCLOPEDIA_INFO_OUTFITS_MOUNTS: {
			const uint16_t outfitsSize = msg.getU16();
			for (auto i = 0; i < outfitsSize; ++i) {
				const uint16_t outfitLooktype = msg.getU16();
				const std::string outfitName = msg.getString();
				const uint8_t outfitAddons = msg.getU8();
				const uint8_t outfitType = msg.getU8();
				const uint32_t outfitCurrent = msg.getU32();

				if (printLog) {
					GreenLog log;
					log.out << std::format(
					    "- [{}] outfitLooktype: {}, outfitName: {}, outfitAddons: {}, outfitType: {}, outfitCurrent: {}", i + 1,
					    outfitLooktype, outfitName, outfitAddons, outfitType, outfitCurrent);
				}
			}

			if (outfitsSize > 0) {
				const uint8_t outfitLookHead = msg.getU8();
				const uint8_t outfitLookBody = msg.getU8();
				const uint8_t outfitLookLegs = msg.getU8();
				const uint8_t outfitLookFeet = msg.getU8();

				if (printLog) {
					GreenLog log;
					log.out << std::format("--- outfitLookHead: {}, outfitLookBody: {}, outfitLookLegs: {}, outfitLookFeet: {}",
					                       outfitLookHead, outfitLookBody, outfitLookLegs, outfitLookFeet);
				}
			}

			const uint16_t mountsSize = msg.getU16();
			for (auto i = 0; i < mountsSize; ++i) {
				const uint16_t mountLooktype = msg.getU16();
				const std::string mountName = msg.getString();
				const uint8_t mountType = msg.getU8();
				const uint32_t mountCurrent = msg.getU32();

				if (printLog) {
					GreenLog log;
					log.out << std::format("- [{}] mountLooktype: {}, mountName: {}, mountType: {}, mountCurrent: {}", i + 1,
					                       mountLooktype, mountName, mountType, mountCurrent);
				}
			}

			if (mountsSize > 0) {
				const uint8_t mountLookHead = msg.getU8();
				const uint8_t mountLookBody = msg.getU8();
				const uint8_t mountLookLegs = msg.getU8();
				const uint8_t mountLookFeet = msg.getU8();

				if (printLog) {
					GreenLog log;
					log.out << std::format("--- mountLookHead: {}, mountLookBody: {}, mountLookLegs: {}, mountLookFeet: {}",
					                       mountLookHead, mountLookBody, mountLookLegs, mountLookFeet);
				}
			}

			const uint16_t familiarsSize = msg.getU16();
			for (auto i = 0; i < familiarsSize; ++i) {
				const uint16_t familiartype = msg.getU16();
				const std::string familiarName = msg.getString();
				const uint8_t familiarType = msg.getU8();
				const uint32_t familiarCurrent = msg.getU32();

				if (printLog) {
					GreenLog log;
					log.out << std::format("- [{}] familiartype: {}, familiarName: {}, familiarType: {}, familiarCurrent: {}",
					                       i + 1, familiartype, familiarName, familiarType, familiarCurrent);
				}
			}

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- Outfits/Mounts Info - outfits {}, mounts {}, familiars {}", outfitsSize, mountsSize,
				                       familiarsSize);
			}

			break;
		}
		case CyclopediaCharacterInfoTypeEnums::CYCLOPEDIA_INFO_STORE_SUMMARY: {
			// Boosts de XP
			const uint32_t xpBoostTime = msg.getU32();
			const uint32_t dailyRewardBoost = msg.getU32();

			// Bencaos de XP
			const uint8_t blessingCount = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- Store Sumary Info - xpBoostTime: {}, dailyRewardBoost: {}, blessingCount: {}",
				                       xpBoostTime, dailyRewardBoost, blessingCount);
			}

			for (auto i = 0; i < blessingCount; ++i) {
				const std::string blessName = msg.getString();
				bool isBlessed = msg.getBool();

				if (printLog) {
					GreenLog log;
					log.out << std::format("- [{}] blessName '{}', isBlessed: {}", i + 1, blessName,
					                       isBlessed ? "true" : "false");
				}
			}

			// Presa
			const uint8_t permanentPreySlots = msg.getU8();
			const uint8_t preyWildcards = msg.getU8();

			// Quadro de Tarefas
			const bool permanentWeeklyTaskExpansion = msg.getBool();

			// Recompensa Diaria
			const uint8_t instantRewardAcess = msg.getU8();

			// Amuletos
			const bool hasCharmExpansion = msg.getBool();

			// Empregados
			const uint8_t purchasedHirelings = msg.getU8();

			const uint8_t hirelingJobsSize = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format(
				    "--- permanentPreySlots: {}, preyWildcards: {}, permanentWeeklyTaskExpansion: {}, instantRewardAcess: {}"
				    "\n--- hasCharmExpansion: {}, purchasedHirelings: {}, hirelingJobsSize: {}",
				    permanentPreySlots, preyWildcards, permanentWeeklyTaskExpansion ? "true" : "false", instantRewardAcess,
				    hasCharmExpansion ? "true" : "false", purchasedHirelings, hirelingJobsSize);
			}

			for (auto i = 0; i < hirelingJobsSize; ++i) {
				const uint8_t skill = msg.getU8();

				if (printLog) {
					GreenLog log;
					log.out << std::format("- [{}] skill: {}", i + 1, skill);
				}
			}

			const uint8_t hirelingOutfitsSize = msg.getU8();

			const uint16_t houseItemsCount = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- hirelingOutfitsSize: {}, houseItemsCount: {}", hirelingOutfitsSize,
				                       houseItemsCount);
			}

			auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

			for (auto i = 0; i < houseItemsCount; ++i) {
				const uint16_t itemId = msg.getU16();
				std::string itemName = msg.getString();
				uint8_t itemAmount = msg.getU8();

				if (printLog) {
					std::string itemNameDatabase = db.getItemName(itemId);

					GreenLog log;
					log.out << std::format(
					    "- [{}] houseItemId: {} (itemNameDatabase: '{}'), houseItemName: '{}', houseItemAmount: {}",
					    msg.getOpcodeName(), itemId, itemNameDatabase, itemName, itemAmount);
				}
			}

			break;
		}
		case CyclopediaCharacterInfoTypeEnums::CYCLOPEDIA_INFO_INSPECTION: {
			const uint8_t inventoryItemsSize = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- Inspection Info - inventoryItemsSize: {}", inventoryItemsSize);
			}

			for (auto i = 0; i < inventoryItemsSize; ++i) {
				const uint8_t slot = msg.getU8();
				const std::string itemName = msg.getString();

				const uint16_t itemId = getItem(0, msg);

				if (printLog) {
					GreenLog log;
					log.out << std::format("-- [{}] slot: {}, itemName: '{}', itemId: {}", i + 1, slot, itemName, itemId);
				}

				const uint8_t itemImbuements = msg.getU8();
				for (auto x = 0; x < itemImbuements; ++x) {
					const uint16_t imbuementId = msg.getU16();

					if (printLog) {
						GreenLog log;
						log.out << std::format("-- [{}] imbuementId: {}", x + 1, imbuementId);
					}
				}

				const uint8_t descriptions = msg.getU8();
				for (auto z = 0; z < descriptions; ++z) {
					const std::string descriptionName = msg.getString();
					const std::string description = msg.getString();

					if (printLog) {
						GreenLog log;
						log.out << std::format("-- descriptionName: {}, description: {}", descriptionName, description);
					}
				}
			}

			const std::string playerName = msg.getString();
			const uint16_t outfitLooktype = getOutfit(msg);
			ttrace::protocol::otcr::readOutfitExtras(msg);  // Canary AddOutfit(..., false) grava os extras OTCR mesmo sem mount

			const uint8_t playerDescriptionSize = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- playerName: '{}', outfitLooktype: {}, playerDescriptionSize: {}", playerName,
				                       outfitLooktype, playerDescriptionSize);
			}

			for (auto i = 0; i < playerDescriptionSize; ++i) {
				const std::string descriptionKey = msg.getString();
				const std::string descriptionValue = msg.getString();

				if (printLog) {
					GreenLog log;
					log.out << std::format("-- [{}] descriptionKey: {}, descriptionValue: {}", i + 1, descriptionKey,
					                       descriptionValue);
				}
			}

			break;
		}
		case CyclopediaCharacterInfoTypeEnums::CYCLOPEDIA_INFO_BADGES: {
			const bool showAccountInformation = msg.getBool();
			if (!showAccountInformation) {
				if (printLog) {
					GreenLog log;
					log.out << std::format("--- Badges - showAccountInformation: {}", showAccountInformation ? "true" : "false");
				}
				break;
			}

			const bool playerOnline = msg.getBool();
			const bool playerPremium = msg.getBool();
			const std::string loyaltyTitle = msg.getString();
			const uint8_t badgeCount = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- Badges - playerOnline: {}, playerPremium: {}, loyaltyTitle: '{}', badgeCount: {}",
				                       playerOnline ? "true" : "false", playerPremium ? "true" : "false", loyaltyTitle,
				                       badgeCount);
			}

			for (auto i = 0; i < badgeCount; ++i) {
				const uint32_t badgeId = msg.getU32();
				const std::string badgeName = msg.getString();

				if (printLog) {
					GreenLog log;
					log.out << std::format("-- badgeId: {}, badgeName: {}", badgeId, badgeName);
				}
			}

			break;
		}
		case CyclopediaCharacterInfoTypeEnums::CYCLOPEDIA_INFO_TITLES: {
			const uint8_t currentTitle = msg.getU8();
			const uint8_t titleCount = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- Tittles - currentTitle: {}, titleCount: {}", currentTitle, titleCount);
			}

			for (auto i = 0; i < titleCount; ++i) {
				const uint8_t titleId = msg.getU8();
				const std::string titleName = msg.getString();
				const std::string titleDescription = msg.getString();
				const bool isTitlePermanent = msg.getBool();
				const bool isTitleUnlocked = msg.getBool();

				if (printLog) {
					GreenLog log;
					log.out << std::format(
					    "-- titleId: {}, titleName: '{}', titleDescription: '{}', isTitlePermanent: {}, isTitleUnlocked: {}",
					    titleId, titleName, titleDescription, isTitlePermanent ? "true" : "false",
					    isTitleUnlocked ? "true" : "false");
				}
			}

			break;
		}
		case CyclopediaCharacterInfoTypeEnums::CYCLOPEDIA_INFO_OFFENCE_STATS: {
			addCyclopediaSkills(msg, SkillsEnums::SKILL_CRITICAL_HIT_CHANCE, protocolVersion);
			addCyclopediaSkills(msg, SkillsEnums::SKILL_CRITICAL_HIT_DAMAGE, protocolVersion);
			addCyclopediaSkills(msg, SkillsEnums::SKILL_LIFE_LEECH_AMOUNT, protocolVersion);
			addCyclopediaSkills(msg, SkillsEnums::SKILL_MANA_LEECH_AMOUNT, protocolVersion);

			// investida
			const double onslaughtTotal = msg.getDouble();
			const double onslaughtAmplification = msg.getDouble();
			const double onslaught = msg.getDouble();
			const double onslaughtEventBonus = msg.getDouble();

			const double cleavePercent = msg.getDouble();

			if (printLog) {
				GreenLog log;
				log.out << std::format("\n--- Offence Stats - onslaughtTotal: {}, onslaughtAmplification: {}, onslaught: {}, "
				                       "onslaughtEventBonus: {}, cleavePercent: {}\n",
				                       onslaughtTotal, onslaughtAmplification, onslaught, onslaughtEventBonus, cleavePercent);
			}

			// tiro perfeito
			const uint8_t limitRange = (protocolVersion >= 1510) ? 7 : 5;
			for (auto i = 0; i < limitRange; ++i) {
				const uint16_t perfectShotDamage = msg.getU16();

				if (printLog) {
					GreenLog log;
					log.out << std::format("-- [{}] perfectShotDamage: {}", i + 1, perfectShotDamage);
				}
			}

			// dano e cura fixos
			const uint16_t flatDamageTotal = msg.getU16();
			const uint16_t flatDamageLevel = msg.getU16();
			const uint16_t flatDamageWheel = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("\n--- flatDamageTotal: {}, flatDamageLevel: {}, flatDamageWheel: {}", flatDamageTotal,
				                       flatDamageLevel, flatDamageWheel);
			}

			// bonus de ataque por habilidade
			const uint16_t weaponAttack = msg.getU16();
			const uint16_t weaponFlatModifier = msg.getU16();
			const uint16_t weaponDamage = msg.getU16();

			const uint8_t weaponSkillType = msg.getU8();
			const uint16_t weaponSkillLevel = msg.getU16();

			const uint16_t weaponSkillModifier = msg.getU16();
			const uint8_t weaponElement = msg.getU8();

			const double weaponElementDamage = msg.getDouble();
			const uint8_t weaponElementType = msg.getU8();

			// precisao de combate a distancia
			const uint8_t distanceAccuracyCount = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format(
				    "--- weaponAttack: {}, weaponFlatModifier: {}, weaponDamage: {}, weaponSkillType: {}, weaponSkillLevel: {}"
				    "\n--- weaponSkillModifier: {}, weaponElement: {}, weaponElementDamage: {}, weaponElementType: {}",
				    weaponAttack, weaponFlatModifier, weaponDamage, weaponSkillType, weaponSkillLevel, weaponSkillModifier,
				    weaponElement, weaponElementDamage, weaponElementType);
			}

			for (auto i = 0; i < distanceAccuracyCount; ++i) {
				const uint8_t distanceAccuracyRange = msg.getU8();
				const double distanceAccuracyValue = msg.getDouble();

				if (printLog) {
					GreenLog log;
					log.out << std::format("-- [{}] distanceAccuracyRange: {}, distanceAccuracyValue: {}", i + 1,
					                       distanceAccuracyRange, distanceAccuracyValue);
				}
			}

			if (protocolVersion >= 1510) {
				const double againstPowerfulFoes = msg.getDouble();

				const uint16_t specificTargetSize = msg.getU16();

				if (printLog) {
					GreenLog log;
					log.out << std::format("\n--- againstPowerfulFoes: {}, specificTargetSize: {}", againstPowerfulFoes,
					                       specificTargetSize);
				}

				for (auto i = 0; i < specificTargetSize; ++i) {
					const std::string specificTargetName = msg.getString();
					const double against = msg.getDouble();

					if (printLog) {
						GreenLog log;
						log.out << std::format("-- [{}] specificTargetName: {}, against: {}", i + 1, specificTargetName, against);
					}
				}

				const uint8_t criticalChanceByTypeSize = msg.getU8();

				if (printLog) {
					GreenLog log;
					log.out << std::format("\n--- criticalChanceByTypeSize: {}", criticalChanceByTypeSize);
				}

				for (auto i = 0; i < criticalChanceByTypeSize; ++i) {
					const uint8_t elementType = msg.getU8();
					const double percentForElementSpell = msg.getDouble();

					if (printLog) {
						GreenLog log;
						log.out << std::format("-- [{}] elementType: {}, percentForElementSpell: {}", i + 1, elementType,
						                       percentForElementSpell);
					}
				}

				const double criticalChanceByTypeForOffensiveRunes = msg.getDouble();
				const double criticalChanceByTypeForAutoAttack = msg.getDouble();

				if (printLog) {
					GreenLog log;
					log.out << std::format(
					    "\n--- criticalChanceByTypeForOffensiveRunes: {}, criticalChanceByTypeForAutoAttack: {}",
					    criticalChanceByTypeForOffensiveRunes, criticalChanceByTypeForAutoAttack);
				}

				const uint8_t criticalDamageByTypeSize = msg.getU8();

				if (printLog) {
					GreenLog log;
					log.out << std::format("\n--- criticalDamageByTypeSize: {}", criticalDamageByTypeSize);
				}

				for (auto i = 0; i < criticalDamageByTypeSize; ++i) {
					const uint8_t elementType = msg.getU8();
					const double percentForElementSpell = msg.getDouble();

					if (printLog) {
						GreenLog log;
						log.out << std::format("-- [{}] elementType: {}, percentForElementSpell: {}", i + 1, elementType,
						                       percentForElementSpell);
					}
				}

				const double criticalDamageByTypeForOffensiveRunes = msg.getDouble();
				const double criticalDamageByTypeForAutoAttack = msg.getDouble();

				const uint16_t lifeGainOnHit = msg.getU16();
				const uint16_t lifeGainOnKill = msg.getU16();
				const uint16_t manaGainOnHit = msg.getU16();
				const uint16_t manaGainOnKill = msg.getU16();

				if (printLog) {
					GreenLog log;
					log.out << std::format(
					    "\n--- criticalDamageByTypeForOffensiveRunes: {}, criticalDamageByTypeForAutoAttack: {}"
					    "\n--- lifeGainOnHit: {}, lifeGainOnKill: {}, manaGainOnHit: {}, manaGainOnKill: {}",
					    criticalDamageByTypeForOffensiveRunes, criticalDamageByTypeForAutoAttack, lifeGainOnHit, lifeGainOnKill,
					    manaGainOnHit, manaGainOnKill);
				}

				const uint8_t autoAttackExtraDamageSize = msg.getU8();

				if (printLog) {
					GreenLog log;
					log.out << std::format("\n--- autoAttackExtraDamageSize: {}", autoAttackExtraDamageSize);
				}

				for (auto i = 0; i < autoAttackExtraDamageSize; ++i) {
					const uint8_t enumType1 = msg.getU8();
					const double unknown1 = msg.getDouble();
					const double SomaAutomaticamenteComOsDeBaixo1 = msg.getDouble();

					if (printLog) {
						GreenLog log;
						log.out << std::format("-- [{}] enumType1: {}, unknown1: {}, SomaAutomaticamenteComOsDeBaixo1: {}", i + 1,
						                       enumType1, unknown1, SomaAutomaticamenteComOsDeBaixo1);
					}
				}

				const uint8_t extraSpellDamageSize = msg.getU8();

				if (printLog) {
					GreenLog log;
					log.out << std::format("\n--- extraSpellDamageSize: {}", extraSpellDamageSize);
				}

				for (auto i = 0; i < extraSpellDamageSize; ++i) {
					const uint8_t enumType1 = msg.getU8();
					const double unknown1 = msg.getDouble();
					const double SomaAutomaticamenteComOsDeBaixo1 = msg.getDouble();

					if (printLog) {
						GreenLog log;
						log.out << std::format("-- [{}] enumType1: {}, unknown1: {}, SomaAutomaticamenteComOsDeBaixo1: {}", i + 1,
						                       enumType1, unknown1, SomaAutomaticamenteComOsDeBaixo1);
					}
				}

				const uint8_t extraSpellHealingSize = msg.getU8();

				if (printLog) {
					GreenLog log;
					log.out << std::format("\n--- extraSpellHealingSize: {}", extraSpellHealingSize);
				}

				for (auto i = 0; i < extraSpellHealingSize; ++i) {
					const uint8_t enumType1 = msg.getU8();
					const double unknown1 = msg.getDouble();
					const double SomaAutomaticamenteComOsDeBaixo1 = msg.getDouble();

					if (printLog) {
						GreenLog log;
						log.out << std::format("-- [{}] enumType1: {}, unknown1: {}, SomaAutomaticamenteComOsDeBaixo1: {}", i + 1,
						                       enumType1, unknown1, SomaAutomaticamenteComOsDeBaixo1);
					}
				}
			}

			if (protocolVersion >= 1520) {
				const double damageToTargetsAbove95PercentHp = msg.getDouble();
				const double damageToTargetsBelow30PercentHp = msg.getDouble();
				const double armorPenetrationMultiplier = msg.getDouble();

				if (printLog) {
					GreenLog log;
					log.out << std::format("\n--- damageToTargetsAbove95PercentHp: {}, damageToTargetsBelow30PercentHp: {}, "
					                       "armorPenetrationMultiplier: {}",
					                       damageToTargetsAbove95PercentHp, damageToTargetsBelow30PercentHp,
					                       armorPenetrationMultiplier);
				}

				const uint8_t elemPierceBonusesSize = msg.getU8();

				if (printLog) {
					GreenLog log;
					log.out << std::format("\n--- elemPierceBonusesSize: {}", elemPierceBonusesSize);
				}

				for (auto i = 0; i < elemPierceBonusesSize; ++i) {
					const uint8_t elementId = msg.getU8();
					const double modifier = msg.getDouble();

					if (printLog) {
						GreenLog log;
						log.out << std::format("-- [{}] elementId: {}, modifier: {}", i + 1, elementId, modifier);
					}
				}
			}

			break;
		}
		case CyclopediaCharacterInfoTypeEnums::CYCLOPEDIA_INFO_DEFENCE_STATS: {
			const double dodgeTotal = msg.getDouble();
			const double dodgeBase = msg.getDouble();
			const double dodgeBonus = msg.getDouble();
			const double unknown1Double = msg.getDouble();  // unused dodge component
			const double dodgeWheel = msg.getDouble();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- dodgeTotal: {}, dodgeBase: {}, dodgeBonus: {}, unknown1Double: {}, dodgeWheel: {}",
				                       dodgeTotal, dodgeBase, dodgeBonus, unknown1Double, dodgeWheel);
			}

			const uint32_t magicShieldCapacity = msg.getU32();
			const uint16_t magicShieldCapacityFlat = msg.getU16();
			const double magicShieldCapacityPercent = msg.getDouble();

			if (printLog) {
				GreenLog log;
				log.out << std::format(
				    "--- magicShieldCapacity: {}, magicShieldCapacityFlat: {}, magicShieldCapacityPercent: {}",
				    magicShieldCapacity, magicShieldCapacityFlat, magicShieldCapacityPercent);
			}

			const uint16_t reflectFlat = msg.getU16();
			const uint16_t armor = msg.getU16();
			const uint16_t mantra = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- reflectFlat: {}, armor: {}, mantra: {}", reflectFlat, armor, mantra);
			}

			const uint16_t defense = msg.getU16();
			const uint16_t defenseEquipament = msg.getU16();
			const uint8_t unknown1U16 = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- defense: {}, defenseEquipament: {}, unknown1U16: {}", defense, defenseEquipament,
				                       unknown1U16);
			}

			const uint16_t shieldingSkill = msg.getU16();
			const uint16_t defenseWheel = msg.getU16();
			const uint16_t combatTacticsDefense = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- shieldingSkill: {}, defenseWheel: {}, combatTacticsDefense: {}", shieldingSkill,
				                       defenseWheel, combatTacticsDefense);
			}

			const double mitigation = msg.getDouble();
			const double unknown2Double = msg.getDouble();
			const double mitigationEquipment = msg.getDouble();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- mitigation: {}, unknown2Double: {}, mitigationEquipment: {}", mitigation,
				                       unknown2Double, mitigationEquipment);
			}

			const double mitigationShield = msg.getDouble();
			const double mitigationWheel = msg.getDouble();
			const double combatTacticsMitigation = msg.getDouble();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- mitigationShield: {}, mitigationWheel: {}, combatTacticsMitigation: {}",
				                       mitigationShield, mitigationWheel, combatTacticsMitigation);
			}

			const uint8_t combatsCount = msg.getU8();
			for (auto i = 0; i < combatsCount; ++i) {
				const uint8_t unknownU8 = msg.getU8();  // recebe 4 no canary
				const uint8_t elementCombatType = msg.getU8();
				const double clientModifier = msg.getDouble();

				if (printLog) {
					GreenLog log;
					log.out << std::format("-- [{}] unknownU8: {}, elementCombatType: {}, clientModifier: {}", i + 1, unknownU8,
					                       elementCombatType, clientModifier);
				}
			}

			break;
		}
		case CyclopediaCharacterInfoTypeEnums::CYCLOPEDIA_INFO_MISC_STATS: {
			const double momentumTotal = msg.getDouble();
			const double momentumBase = msg.getDouble();
			const double momentumBonus = msg.getDouble();
			const double momentumWheel = msg.getDouble();
			const double momentumEventBonuses = msg.getDouble();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- Misc Stats Info - momentumTotal: {}, momentumBase: {}, momentumBonus: {}, "
				                       "momentumWheel: {}, momentumEventBonuses: {}",
				                       momentumTotal, momentumBase, momentumBonus, momentumWheel, momentumEventBonuses);
			}

			const double transcendenceTotal = msg.getDouble();
			const double transcendenceBase = msg.getDouble();
			const double transcendenceBonus = msg.getDouble();
			const double transcendenceEventBonuses = msg.getDouble();

			if (printLog) {
				GreenLog log;
				log.out << std::format(
				    "--- transcendenceTotal: {}, transcendenceBase: {}, transcendenceBonus: {}, transcendenceEventBonuses: {}",
				    transcendenceTotal, transcendenceBase, transcendenceBonus, transcendenceEventBonuses);
			}

			const double amplificationTotal = msg.getDouble();
			const double amplificationBase = msg.getDouble();
			const double amplificationEventBonuses = msg.getDouble();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- amplificationTotal: {}, amplificationBase: {}, amplificationEventBonuses: {}",
				                       amplificationTotal, amplificationBase, amplificationEventBonuses);
			}

			const uint8_t haveBlesses = msg.getU8();
			const uint8_t totalBlesses = msg.getU8();
			const uint8_t concoctionsCount = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- haveBlesses: {}, totalBlesses: {}, concoctionsCount: {}", haveBlesses, totalBlesses,
				                       concoctionsCount);
			}

			for (auto i = 0; i < concoctionsCount; ++i) {
				const uint16_t concoctionId = msg.getU16();
				const uint8_t unknown1U8 = msg.getU8();
				const uint8_t unknown2U8 = msg.getU8();
				const uint32_t concoctionDuration = msg.getU32();

				if (printLog) {
					GreenLog log;
					log.out << std::format("-- [{}] concoctionId: {}, unknown1U8: {}, unknown2U8: {}, concoctionDuration: {}",
					                       i + 1, concoctionId, unknown1U8, unknown2U8, concoctionDuration);
				}
			}

			const uint8_t activeConsumableCooldownsSize = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("\n--- activeConsumableCooldownsSize: {}", activeConsumableCooldownsSize);
			}

			for (auto i = 0; i < activeConsumableCooldownsSize; ++i) {
				const uint16_t itemId = msg.getU16();
				const uint8_t unknown1U8 = msg.getU8();
				const uint8_t unknown2U8 = msg.getU8();
				const uint32_t duration = msg.getU32();

				if (printLog) {
					GreenLog log;
					log.out << std::format("-- [{}] itemId: {}, unknown1U8: {}, unknown2U8: {}, duration: {}", i + 1, itemId,
					                       unknown1U8, unknown2U8, duration);
				}
			}

			if (protocolVersion >= 1510) {
				const uint8_t weaponProficiencySpellAugmentsSize = msg.getU8();

				if (printLog) {
					GreenLog log;
					log.out << std::format("\n--- weaponProficiencySpellAugmentsSize: {}", weaponProficiencySpellAugmentsSize);
				}

				for (auto i = 0; i < weaponProficiencySpellAugmentsSize; ++i) {
					const uint16_t proficiencySpellOrRunesEnum = msg.getU16();
					const uint8_t proficiencySpellOrRunesBonusEnum = msg.getU8();
					const double bonusValue = msg.getDouble();

					if (printLog) {
						GreenLog log;
						log.out << std::format(
						    "-- [{}] proficiencySpellOrRunesEnum: {}, proficiencySpellOrRunesBonusEnum: {}, bonusValue: {}", i + 1,
						    proficiencySpellOrRunesEnum, proficiencySpellOrRunesBonusEnum, bonusValue);
					}
				}

				const uint8_t skillWheelSpellAugmentsSize = msg.getU8();

				if (printLog) {
					GreenLog log;
					log.out << std::format("\n--- skillWheelSpellAugmentsSize: {}", skillWheelSpellAugmentsSize);
				}

				for (auto i = 0; i < skillWheelSpellAugmentsSize; ++i) {
					const uint16_t skillWheelSpellEnum = msg.getU16();
					const uint8_t skillWheelSpellBonusEnum = msg.getU8();
					const double bonusValue = msg.getDouble();

					if (printLog) {
						GreenLog log;
						log.out << std::format("-- [{}] skillWheelSpellEnum: {}, skillWheelSpellBonusEnum: {}, bonusValue: {}",
						                       i + 1, skillWheelSpellEnum, skillWheelSpellBonusEnum, bonusValue);
					}
				}

				const uint8_t equipmentSpellAugmentsSize = msg.getU8();

				if (printLog) {
					GreenLog log;
					log.out << std::format("\n--- equipmentSpellAugmentsSize: {}", equipmentSpellAugmentsSize);
				}

				for (auto i = 0; i < equipmentSpellAugmentsSize; ++i) {
					const uint16_t equipmentSpellEnum = msg.getU16();
					const uint8_t equipmentSpellBonusEnum = msg.getU8();
					const double bonusValue = msg.getDouble();

					if (printLog) {
						GreenLog log;
						log.out << std::format("-- [{}] equipmentSpellEnum: {}, equipmentSpellBonusEnum: {}, bonusValue: {}", i + 1,
						                       equipmentSpellEnum, equipmentSpellBonusEnum, bonusValue);
					}
				}
			}

			break;
		}
		default: {
			if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
				const auto remaining = msg.getBytes(msg.remaining());

				YellowLog yellowLog;
				yellowLog.out << std::format("--- Unknown type {} ({} bytes): {}", infoType, remaining.size(),
				                             hexPreview(remaining));
			}

			return;
		}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}
#ifdef _MSC_VER
#pragma warning(pop)
#endif

void serverSendTutorial(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t tutorialId = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- tutorialId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), tutorialId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_TOURNAMENT_LEADERBOARD // 0xC5 // 197
// Legacy (source beto / tfs paulistinha). Removido no Canary moderno.
// Layout minimo conhecido (source beto sendTournamentLeaderboard):
//   addByte(0xC5)
//   addByte(0)      -- unknown flag
//   addByte(0x01)   -- "no data available"
// Quando tem dados reais, o layout e muito maior (leaderboard completo) — fazemos parse best-effort
// dos 2 bytes fixos e sinalizamos bytes extras como payload nao mapeado.
void serverSendTournamentLeaderboard(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t unknown = msg.getU8();
		const uint8_t noData = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- unknown: {} noData: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), unknown,
			                       noData);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_HIRELING_NAME_CHANGE // 0xDB // 219
// Legacy (source beto / tfs paulistinha). Removido no Canary moderno.
// Layout (source beto ProtocolGame::sendNameChangeWindow):
//   addByte(0xDB)
//   add<uint32_t> hirelingId (source beto usa creature->getHirelingID())
//   add<uint32_t> creatureId (source beto usa creature->getID())
// Paulistinha chama isso de "sendHirelingName(playerId, creatureId)" com o mesmo layout.
// Normalmente abre uma janela pro player trocar o nome do hireling.
void serverSendHirelingNameChange(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint32_t hirelingId = msg.getU32();
		const uint32_t creatureId = msg.getU32();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- hirelingId: {} creatureId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), hirelingId,
			                       creatureId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCyclopediaMapData(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t mapDataType = msg.getU8();
		const auto opt = magic_enum::enum_cast<CyclopediaMapDataTypes>(mapDataType);
		const std::string typeName = opt ? std::string(magic_enum::enum_name(*opt))
		                                 : std::format("UNKNOWN(0x{:02X})", mapDataType);

		switch (mapDataType) {
		case CyclopediaMapDataTypes::MINI_MAP_MARKER: {
			Position pos = msg.getPosition();
			uint8_t markType = msg.getU8();
			std::string desc = msg.getString();
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- [CIPSOFT 0xDD] {} - pos=({},{},{}), markType={}, desc='{}'",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), typeName,
				                       pos.x, pos.y, pos.z, markType, desc);
			}
			break;
		}
		case CyclopediaMapDataTypes::DISCOVERY_DATA: {
			const uint16_t mainCount = msg.getU16();
			std::string mainStr;
			for (uint16_t i = 0; i < mainCount; ++i) {
				const uint16_t areaId = msg.getU16();
				const uint8_t status = msg.getU8();
				const uint8_t progress = msg.getU8();
				if (i < 5)
					mainStr += std::format("[{}:s{}p{}] ", areaId, status, progress);
			}

			const uint16_t discoveredCount = msg.getU16();
			std::string discoveredStr;
			for (uint16_t i = 0; i < discoveredCount; ++i) {
				uint16_t areaId = msg.getU16();
				if (i < 8)
					discoveredStr += std::format("{} ", areaId);
			}

			const uint16_t discoverableCount = msg.getU16();
			std::string discoverableStr;
			for (uint16_t i = 0; i < discoverableCount; ++i) {
				uint16_t areaId = msg.getU16();
				if (i < 8)
					discoverableStr += std::format("{} ", areaId);
			}

			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- [CIPSOFT 0xDD] {} - mainAreas={} discovered={} discoverable={}"
				                       "\n    main: {}{}"
				                       "\n    discovered: {}{}"
				                       "\n    discoverable: {}{}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), typeName,
				                       mainCount, discoveredCount, discoverableCount, mainStr, mainCount > 5 ? "..." : "",
				                       discoveredStr, discoveredCount > 8 ? "..." : "", discoverableStr,
				                       discoverableCount > 8 ? "..." : "");
			}
			break;
		}
		case CyclopediaMapDataTypes::ACTIVE_RAID: {
			Position pos = msg.getPosition();
			uint8_t state = msg.getU8();
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- [CIPSOFT 0xDD] {} - pos=({},{},{}), state={}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), typeName,
				                       pos.x, pos.y, pos.z, state);
			}
			break;
		}
		case CyclopediaMapDataTypes::IMMINENT_RAID_MAIN_AREA:
		case CyclopediaMapDataTypes::IMMINENT_RAID_SUBAREA: {
			uint16_t areaId = msg.getU16();
			uint8_t numberOfRaids = msg.getU8();
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- [CIPSOFT 0xDD] {} - areaId={}, numberOfRaids={}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), typeName,
				                       areaId, numberOfRaids);
			}
			break;
		}
		case CyclopediaMapDataTypes::SET_DISCOVERY_AREA: {
			uint16_t areaId = msg.getU16();
			uint8_t numToDiscover = msg.getU8();
			uint8_t poiCount = msg.getU8();
			std::string poiStr;
			for (uint8_t i = 0; i < poiCount; ++i) {
				Position pos = msg.getPosition();
				uint8_t state = msg.getU8();
				if (i < 3)
					poiStr += std::format("({},{},{}):{} ", pos.x, pos.y, pos.z, state);
			}
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- [CIPSOFT 0xDD] {} - areaId={}, toDiscover={}, pois={}"
				                       "\n    {}{}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), typeName,
				                       areaId, numToDiscover, poiCount, poiStr, poiCount > 3 ? "..." : "");
			}
			break;
		}
		case CyclopediaMapDataTypes::PASSAGE: {
			Position pos = msg.getPosition();
			uint8_t passageType = msg.getU8();
			uint16_t areaId = msg.getU16();
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- [CIPSOFT 0xDD] {} - pos=({},{},{}), passageType={}, areaId={}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), typeName,
				                       pos.x, pos.y, pos.z, passageType, areaId);
			}
			break;
		}
		case CyclopediaMapDataTypes::SUBAREA_MONSTERS: {
			uint8_t subAreaCount = msg.getU8();
			std::string subStr;
			for (uint8_t i = 0; i < subAreaCount; ++i) {
				uint16_t areaId = msg.getU16();
				uint8_t monsterCount = msg.getU8();
				subStr += std::format("\n    [area {}] {} monsters: ", areaId, monsterCount);
				for (uint8_t j = 0; j < monsterCount; ++j) {
					uint16_t raceId = msg.getU16();
					bool isKnown = msg.getBool();
					uint8_t rarity = msg.getU8();
					subStr += std::format("(race={},known={},rarity={}) ", raceId, isKnown, rarity);
				}
			}
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- [CIPSOFT 0xDD] {} - subAreas={}{}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), typeName,
				                       subAreaCount, subStr);
			}
			break;
		}
		case CyclopediaMapDataTypes::MONSTER_BESTIARY: {
			uint16_t raceId = msg.getU16();
			bool isUnlocked = msg.getBool();
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- [CIPSOFT 0xDD] {} - raceId={}, isUnlocked={}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), typeName,
				                       raceId, isUnlocked);
			}
			break;
		}
		case CyclopediaMapDataTypes::DONATIONS: {
			uint64_t minimumGold = msg.getU64();
			uint8_t donationCount = msg.getU8();
			std::string donStr;
			for (uint8_t i = 0; i < donationCount; ++i) {
				uint16_t areaId = msg.getU16();
				bool hasImproved = msg.getBool();
				uint64_t donated = msg.getU64();
				if (i < 3)
					donStr += std::format("[area{}:{}g,imp={}] ", areaId, donated, hasImproved);
			}
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- [CIPSOFT 0xDD] {} - minGold={}, donations={} {}{}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), typeName,
				                       minimumGold, donationCount, donStr, donationCount > 3 ? "..." : "");
			}
			break;
		}
		case CyclopediaMapDataTypes::SET_CURRENT_AREA: {
			uint16_t areaId = msg.getU16();
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- [CIPSOFT 0xDD] {} - areaId={}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), typeName,
				                       areaId);
			}
			break;
		}
		default: {
			spdlog::warn("[SERVER][CIPSOFT][0xDD] Tipo desconhecido: 0x{:02X}", mapDataType);
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- [CIPSOFT 0xDD] {} (tipo nao parseado)",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), typeName);
			}
			break;
		}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendDailyRewardCollectionState(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t state = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- state: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), state);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_COIN_BALANCE // 0xDF // 223
// Referencia: otclient/src/client/protocolgameparse.cpp:898 (parseCoinBalance)
// Layout:
//   U8 update
//   se update != 0:
//     U32 normalCoins
//     U32 transferableCoins
//     se version >= 1281: U32 auctionCoins
//       se GameTournamentPackets (>= 1200 && < 1314): U32 tournamentCoins
void serverSendCoinBalance(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		uint8_t update = msg.getU8();
		uint32_t normalCoins = 0;
		uint32_t transferableCoins = 0;
		uint32_t auctionCoins = 0;
		uint32_t tournamentCoins = 0;
		bool hasTournament = false;

		if (update) {
			normalCoins = msg.getU32();
			transferableCoins = msg.getU32();
			if (protocolVersion >= 1281) {
				auctionCoins = msg.getU32();
				if (protocolVersion >= 1200 && protocolVersion < 1314) {
					// GameTournamentPackets ativo apenas em 12.00 - 13.14
					tournamentCoins = msg.getU32();
					hasTournament = true;
				}
			}
		}

		if (printLog) {
			GreenLog log;
			if (hasTournament) {
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- update: {}, normal: {}, transferable: {}, auction: {}, tournament: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), update,
				                       normalCoins, transferableCoins, auctionCoins, tournamentCoins);
			} else {
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- update: {}, normal: {}, transferable: {}, auction: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), update,
				                       normalCoins, transferableCoins, auctionCoins);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendStoreError(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t errorType = msg.getU8();
		std::string message = msg.getString();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- type: {}, message: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), errorType,
			                       message);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendRequestPurchaseData(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t offerId = msg.getU32();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- offerId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), offerId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendOpenRewardWall(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t bonusShrine = msg.getU8();
		const uint32_t nextRewardTime = msg.getU32();
		const uint8_t dayStreakDay = msg.getU8();
		const uint8_t wasDailyRewardTaken = msg.getU8();

		uint16_t tokens = 0;
		std::string errorMessage;
		uint32_t timeLeft = 0;

		if (wasDailyRewardTaken != 0) {
			errorMessage = msg.getString();
			const uint8_t tokenFlag = msg.getU8();
			if (tokenFlag != 0) {
				tokens = msg.getU16();
			}
		} else {
			const uint8_t reserved = msg.getU8();  // always 2 (hardcoded, unused)
			if (printLog) {
				GreenLog log;
				log.out << std::format("  reserved: {}", reserved);
			}
			timeLeft = msg.getU32();
			tokens = msg.getU16();
		}

		const uint16_t dayStreakLevel = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format(
			    "[SERVER] Opcode: 0x{:02X} ({}) - {}"
			    "\n--- bonusShrine: {}, nextTime: {}, day: {}, taken: {}, tokens: {}, timeLeft: {}, level: {}, error: '{}'",
			    msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), bonusShrine, nextRewardTime,
			    dayStreakDay, wasDailyRewardTaken, tokens, timeLeft, dayStreakLevel, errorMessage);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendDailyReward(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t days = msg.getU8();

		for (auto i = 0; i < days; ++i) {
			if (printLog) {
				GreenLog log;
				log.out << std::format("  [Day {}] free reward:", i);
			}
			skipDailyRewardDay(msg, printLog);

			if (printLog) {
				GreenLog log;
				log.out << std::format("  [Day {}] premium reward:", i);
			}
			skipDailyRewardDay(msg, printLog);
		}

		const uint8_t bonusCount = msg.getU8();

		for (auto i = 0; i < bonusCount; ++i) {
			const std::string bonusName = msg.getString();  // streak bonus description
			const uint8_t bonusStreak = msg.getU8();        // streak day needed to unlock
			if (printLog) {
				GreenLog log;
				log.out << std::format("  [Bonus {}] name: '{}', streakDay: {}", i, bonusName, bonusStreak);
			}
		}

		const uint8_t maxUnlockableDragons = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- days: {}, bonuses: {}, maxDragons: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), days,
			                       bonusCount, maxUnlockableDragons);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendRewardHistory(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t historyCount = msg.getU8();
		for (auto i = 0; i < historyCount; ++i) {
			const uint32_t timestamp = msg.getU32();
			const uint8_t isPremium = msg.getU8();
			const std::string description = msg.getString();
			const uint16_t dayStreak = msg.getU16();
			if (printLog) {
				GreenLog log;
				log.out << std::format("  [{}] timestamp: {}, premium: {}, streak: {}, desc: '{}'", i, timestamp, isPremium,
				                       dayStreak, description);
			}
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- entries: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       historyCount);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_BOSSTIARY_ENTRY_CHANGED // 0xE6 // 230
// Canary 15.24: sendBosstiaryEntryChanged - notifica o client que o estado
// de um boss no bosstiary mudou (ex: matou um boss novo).
// Layout: U32 bossId
void serverSendBosstiaryEntryChanged(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint32_t bossId = msg.getU32();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- bossId: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), bossId);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendPreyTimeLeft(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t slotId = msg.getU8();
		uint16_t timeLeft = msg.getU16();

		// Tracker capture — atualiza timeLeft do slot ativo
		ttrace::web::capturePreyEvent({slotId, 2, "", 0, 0, 0, timeLeft});

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- slot: {}, timeLeft: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), slotId,
			                       timeLeft);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendPreyData(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t slotId = msg.getU8();
		const uint8_t state = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- slot: {}, state: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), slotId,
			                       state);
		}

		uint8_t option = 0;
		bool isPremium = false;

		switch (state) {
		case 0: {                                  // PreyDataState_Locked
			const bool unlockState = msg.getBool();  // unlock state (premium/store)
			isPremium = unlockState;
			break;
		}
		case 1: {  // PreyDataState_Inactive
			break;
		}
		case 2: {  // PreyDataState_Active
			const std::string monsterName = msg.getString();
			getOutfit(msg);
			const uint8_t bonusType = msg.getU8();
			const uint16_t bonusValue = msg.getU16();
			const uint8_t bonusGrade = msg.getU8();
			const uint16_t timeLeft = msg.getU16();

			// Tracker capture
			ttrace::web::capturePreyEvent({slotId, state, monsterName, bonusType, bonusValue, bonusGrade, timeLeft});

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- monster: '{}', bonusType: {}, bonusValue: {}, grade: {}, timeLeft: {}min",
				                       monsterName, bonusType, bonusValue, bonusGrade, timeLeft);
			}
			break;
		}
		case 3: {  // PreyDataState_Selection
			const uint8_t monsterCount = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- monsterCount: {}", monsterCount);
			}

			for (auto i = 0; i < monsterCount; ++i) {
				const std::string monsterName = msg.getString();
				getOutfit(msg);
				if (printLog) {
					GreenLog log;
					log.out << std::format("-- [Choice {}] monster: '{}'", i, monsterName);
				}
			}
			break;
		}
		case 4: {  // PreyDataState_SelectionChangeMonster
			const uint8_t bonusType = msg.getU8();
			const uint16_t bonusValue = msg.getU16();
			const uint8_t bonusGrade = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- bonusType: {}, bonusValue: {}, grade: {}", bonusType, bonusValue, bonusGrade);
			}

			const uint8_t monsterCount = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- monsterCount: {}", monsterCount);
			}

			for (auto i = 0; i < monsterCount; ++i) {
				const std::string monsterName = msg.getString();
				getOutfit(msg);
				if (printLog) {
					GreenLog log;
					log.out << std::format("-- [Choice {}] monster: '{}'", i, monsterName);
				}
			}
			break;
		}
		case 5: {  // PreyDataState_ListSelection
			const uint16_t raceListCount = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- raceListCount: {}", raceListCount);
			}

			for (auto i = 0; i < raceListCount; ++i) {
				const uint16_t raceId = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("-- [{}] raceId: {}", i, raceId);
				}
			}
			break;
		}
		case 6: {  // PreyDataState_WildcardSelection
			const uint8_t bonusType = msg.getU8();
			const uint16_t bonusValue = msg.getU16();
			const uint8_t bonusGrade = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- bonusType: {}, bonusValue: {}, grade: {}", bonusType, bonusValue, bonusGrade);
			}

			const uint16_t raceListCount = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- raceListCount: {}", raceListCount);
			}

			for (auto i = 0; i < raceListCount; ++i) {
				const uint16_t raceId = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    [{}] raceId: {}", i, raceId);
				}
			}
			break;
		}

		default:
			break;
		}

		uint32_t freeRerollTimeStamp = msg.getU32();
		uint8_t wildcards = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("\n--- freeRerollTimeStamp: {}, wildcards: {}, option: {}", msg.getOpcode(),
			                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), freeRerollTimeStamp,
			                       wildcards, option);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendPreyRerollPrice(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint16_t protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		const uint32_t preyRerollPrice = msg.getU32();
		const uint8_t preyBonusRerollPriceWildcard = msg.getU8();
		const uint8_t preySelectionListPrice = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- preyRerollPrice: {}, preyBonusRerollPriceWildcard: {}, preySelectionListPrice: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       preyRerollPrice, preyBonusRerollPriceWildcard, preySelectionListPrice);
		}

		if (protocolVersion < 1520) {
			const uint32_t taskHuntingRerollPrice1 = msg.getU32();
			const uint32_t taskHuntingRerollPrice2 = msg.getU32();
			const uint8_t taskHuntingSelectionListPrice = msg.getU8();
			const uint8_t taskHuntingBonusRerollPrice = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- taskHuntingRerollPrice1: {}, taskHuntingRerollPrice2: {}, "
				                       "taskHuntingSelectionListPrice: {}, taskHuntingBonusRerollPrice: {}",
				                       taskHuntingRerollPrice1, taskHuntingRerollPrice2, taskHuntingSelectionListPrice,
				                       taskHuntingBonusRerollPrice);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendShowDescription(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t offerId = msg.getU32();
		std::string description = msg.getString();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- offerId: {} description: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), offerId,
			                       description.substr(0, 80));
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_IMBUEMENT_DATA // 0xEB // 235
// Canary openImbuementWindow (Imbuement_Window_t):
//   IMBUEMENT_WINDOW_CHOICE      = 0  -> U16(0) + U32(0)
//   IMBUEMENT_WINDOW_SELECT_ITEM = 1  -> U16 itemId + [U8 tier se classificado] + U8 slotCount + slots + U16 imbCount + imbs + U32 matCount + mats
//   IMBUEMENT_WINDOW_SCROLL      = 2  -> U8(0) + U8(0) + U16 imbCount + imbs + U32 matCount + mats
// Header (todas variantes): U8 type + U8 unknown(0x00)
void serverSendImbuementWindow(NetworkMessage& msg, bool printLog = true) {
	try {
		using ttrace::protocol::enums::Imbuement_Window_t;

		const uint8_t windowType = msg.getU8();
		const uint8_t unknown = msg.getU8();  // sempre 0x00

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		if (windowType == Imbuement_Window_t::IMBUEMENT_WINDOW_CHOICE) {
			const uint16_t emptyItemId = msg.getU16();
			const uint32_t emptyPadding = msg.getU32();
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- type: {} (CHOICE), unknown: {}, emptyId: {}, padding: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), windowType,
				                       unknown, emptyItemId, emptyPadding);
			}

		} else if (windowType == Imbuement_Window_t::IMBUEMENT_WINDOW_SELECT_ITEM) {
			// IMBUEMENT_WINDOW_SELECT_ITEM
			const uint16_t itemId = msg.getU16();
			const ItemType& item = db.getItemDatabase(itemId);

			uint8_t tier = 0;
			if (item.upgradeClassification > 0) {
				tier = msg.getU8();
			}

			const uint8_t slotCount = msg.getU8();
			uint8_t occupiedSlots = 0;

			for (auto slotIndex = 0; slotIndex < slotCount; ++slotIndex) {
				const uint8_t slotState = msg.getU8();
				if (slotState == 0x01) {
					if (printLog) {
						GreenLog log;
						log.out << std::format("      [Slot {}] imbued:", slotIndex);
					}
					skipImbuementEntry(msg, printLog);
					const uint32_t remainingDuration = msg.getU32();
					const uint32_t removalCost = msg.getU32();
					if (printLog) {
						GreenLog log;
						log.out << std::format("        --- remainingDuration: {}s, removalCost: {}", remainingDuration,
						                       removalCost);
					}
					++occupiedSlots;
				} else if (printLog) {
					GreenLog log;
					log.out << std::format("      [Slot {}] empty", slotIndex);
				}
			}

			const uint16_t availableImbuements = msg.getU16();
			if (printLog) {
				GreenLog log;
				log.out << std::format("    --- availableImbuements: {}", availableImbuements);
			}
			for (auto i = 0; i < availableImbuements; ++i) {
				skipImbuementEntry(msg, printLog);
			}

			const uint32_t neededMaterialCount = msg.getU32();
			for (uint32_t i = 0; i < neededMaterialCount; ++i) {
				const uint16_t materialItemId = msg.getU16();
				const uint16_t materialAmount = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    [Material {}] itemId: {}, amount: {}", i, materialItemId, materialAmount);
				}
			}

			std::string itemNameDatabase = db.getItemName(itemId);
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- type: {} (SELECT_ITEM), itemId: {} ('{}'), tier: {}, slots: {} (active {}), "
				                       "imbuements: {}, materials: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), windowType,
				                       itemId, itemNameDatabase, tier, slotCount, occupiedSlots, availableImbuements,
				                       neededMaterialCount);
			}

		} else if (windowType == Imbuement_Window_t::IMBUEMENT_WINDOW_SCROLL) {
			(void)msg.getU8();  // unknown
			(void)msg.getU8();  // unknown

			const uint16_t availableImbuements = msg.getU16();
			if (printLog) {
				GreenLog log;
				log.out << std::format("    --- scrollImbuements: {}", availableImbuements);
			}
			for (auto i = 0; i < availableImbuements; ++i) {
				skipImbuementEntry(msg, printLog);
			}

			const uint32_t neededMaterialCount = msg.getU32();
			for (uint32_t i = 0; i < neededMaterialCount; ++i) {
				const uint16_t materialItemId = msg.getU16();
				const uint16_t materialAmount = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    [Material {}] itemId: {}, amount: {}", i, materialItemId, materialAmount);
				}
			}

			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- type: {} (SCROLL), imbuements: {}, materials: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), windowType,
				                       availableImbuements, neededMaterialCount);
			}
		} else {
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- type: {} (UNKNOWN)",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
				                       windowType);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendCloseImbuementWindow(NetworkMessage& msg, bool printLog = true) {
	try {
		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
			                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendError(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t errorCode = msg.getU8();
		std::string message = msg.getString();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- code: {}, msg: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), errorCode,
			                       message);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendResourceBalance(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t resourceTypeByte = msg.getU8();
		ResourceTypes resourceType = static_cast<ResourceTypes>(resourceTypeByte);

		const auto opt = magic_enum::enum_cast<ResourceTypes>(resourceTypeByte);
		const std::string_view resourceName = opt ? magic_enum::enum_name(*opt) : "RESOURCE_UNKNOWN";

		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		uint64_t valueBalance = 0;
		if (resourceType == ResourceTypes::RESOURCE_CHARM) {
			valueBalance = msg.getU32();
		} else if (resourceType == ResourceTypes::RESOURCE_MINOR_CHARM) {
			valueBalance = msg.getU32();
		} else if (resourceType == ResourceTypes::RESOURCE_MAX_CHARM) {
			valueBalance = msg.getU32();
		} else if (resourceType == ResourceTypes::RESOURCE_MAX_MINOR_CHARM) {
			valueBalance = msg.getU32();
		} else if (resourceType == ResourceTypes::RESOURCE_BOUNTY_POINTS && protocolVersion >= 1520) {
			valueBalance = msg.getU32();
		} else if (resourceType == ResourceTypes::RESOURCE_SOULSEALS_POINTS && protocolVersion >= 1520) {
			valueBalance = msg.getU32();
		} else if (resourceType == ResourceTypes::RESOURCE_UNKNOWN_80 && protocolVersion >= 1520) {
			// Tibia 15.20+: tipo 80 (nome ainda nao identificado). Wire dump
			// confirma 6 bytes totais = u8 op + u8 type + u32 value.
			valueBalance = msg.getU32();
		} else {
			valueBalance = msg.getU64();
		}

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- resourceType: {} ({}), value: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), resourceName,
			                       resourceTypeByte, valueBalance);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendTibiaTime(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t hours = msg.getU8();
		const uint8_t minutes = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- time: {}h {}m",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), hours,
			                       minutes);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_QUEST_LIST // 0xF0 // 240 // REVISADO VERSION 1511
void serverSendQuestList(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t questCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- questCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), questCount);
		}

		for (auto i = 0; i < questCount; ++i) {
			uint16_t questId = msg.getU16();
			std::string questName = msg.getString();
			bool completed = msg.getBool();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- [{}]: id = {}, name = '{}', completed = {}", i + 1, questId, questName, completed);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_QUEST_LINE // 0xF1 // 241
// Referencia: otclient/src/client/protocolgameparse.cpp:3506 (parseQuestLine)
// Layout: U16 questId + U8 missionCount + [U16 missionId (>= 1200) + string name + string desc] loop
void serverSendQuestLine(NetworkMessage& msg, bool printLog = true) {
	try {
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());

		uint16_t questId = msg.getU16();
		uint8_t missionCount = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- questId: {}, missionCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), questId,
			                       missionCount);
		}

		for (auto i = 0; i < missionCount; ++i) {
			uint16_t missionId = 0;
			if (protocolVersion >= 1200) {
				missionId = msg.getU16();
			}
			std::string missionName = msg.getString();
			std::string missionDesc = msg.getString();

			if (printLog) {
				GreenLog log;
				log.out << std::format("--- [{}]: missionId={}, name='{}', desc='{}'", i + 1, missionId, missionName,
				                       missionDesc.substr(0, 50));
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_COIN_BALANCE_UPDATING // 0xF2 // 242
// Canary/TFS: envia apenas U8(0x01) como flag "is updating".
// Os dados reais de coins vem no pacote 0xDF (SERVER_COIN_BALANCE).
// Nota: o OTClient real (CipSoft) parseia mais campos em version >= 1291,
// mas servidores Canary/TFS enviam apenas 1 byte.
void serverSendCoinBalanceUpdating(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t isUpdating = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- isUpdating: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), isUpdating);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendChannelEvent(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t channelId = msg.getU16();
		std::string playerName = msg.getString();
		uint8_t channelEvent = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- channelId: {}, playerName: '{}', event: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), channelId,
			                       playerName, channelEvent);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendItemInfo(NetworkMessage& msg, bool printLog = true) {
	try {
		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		const uint8_t itemCount = msg.getU8();
		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- itemCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemCount);
		}
		for (uint8_t i = 0; i < itemCount; ++i) {
			const uint16_t itemId = msg.getU16();
			const uint8_t data = msg.getU8();
			const std::string name = msg.getString();
			if (printLog) {
				std::string itemNameDatabase = db.getItemName(itemId);
				GreenLog log;
				log.out << std::format("--- [{}] itemId: {} (db: '{}'), data: {}, name: '{}'", i, itemId, itemNameDatabase,
				                       data, name);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_PLAYER_INVENTORY // 0xF5 // 245 // REVISADO VERSION 1511
void serverSendPlayerInventory(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t totalItemsCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- totalItemsCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       totalItemsCount);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		for (auto i = 0; i < totalItemsCount; ++i) {
			uint16_t itemId = msg.getU16();
			uint8_t tier = msg.getU8();

			uint32_t count = 0;
			uint8_t firstByte = msg.getU8();
			if (firstByte < 0x40) {
				count = firstByte;
			} else if (firstByte < 0x80) {
				uint8_t secondByte = msg.getU8();
				count = ((firstByte - 64) << 8) + secondByte;
			} else {
				uint8_t byte1 = msg.getU8();
				uint8_t byte2 = msg.getU8();
				uint8_t byte3 = msg.getU8();
				count = (byte1 << 16) + (byte2 << 8) + byte3;
			}

			if (printLog) {
				std::string itemNameDatabase = db.getItemName(itemId);

				GreenLog log;
				log.out << std::format("--- [{}] itemId = {} (itemNameDatabase: '{}'), tier = {}, count = {}", i + 1, itemId,
				                       itemNameDatabase, tier, count);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendMarketEnter(NetworkMessage& msg, bool printLog = true) {
	try {
		uint8_t offers = msg.getU8();
		uint16_t itemCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- offers: {}, items: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), offers,
			                       itemCount);
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();

		for (int i = 0; i < itemCount; ++i) {
			uint16_t itemId = msg.getU16();

			// Para itens classificados, le o tier
			uint8_t tier = 0;
			uint8_t classification = ttrace::protocol::items::ItemDatabase::getInstance().getUpgradeClassification(itemId);
			if (classification > 0) {
				tier = msg.getU8();
			}

			uint16_t amount = msg.getU16();

			if (printLog) {
				std::string itemNameDatabase = db.getItemName(itemId);

				GreenLog log;
				log.out << std::format("--- [{}] itemId = {} (itemNameDatabase: '{}'), tier = {}, count = {}", i + 1, itemId,
				                       itemNameDatabase, tier, amount);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendMarketLeave(NetworkMessage& msg, bool printLog = true) {
	try {
		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}", msg.getOpcode(),
			                       static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName());
		}
	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendMarketDetail(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t itemId = msg.getU16();

		// Tier (para itens classificados)
		std::optional<uint8_t> tier;
		uint8_t classification = ttrace::protocol::items::ItemDatabase::getInstance().getUpgradeClassification(itemId);
		if (classification > 0) {
			tier = msg.getU8();
		}

		// Descricoes (pares chave-valor descrevendo o item)
		uint8_t descriptionCount = msg.getU8();
		std::vector<std::pair<std::string, std::string>> descriptions;
		for (auto i = 0; i < descriptionCount; ++i) {
			std::string key = msg.getString();
			std::string value = msg.getString();
			descriptions.push_back({key, value});

			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "[{}] {} = '{}'",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), i + 1, key,
				                       value);
			}
		}

		// Estatisticas de compra (jogadores comprando este item)
		uint32_t purchaseStatsCount = msg.getU32();
		uint64_t totalPurchaseTransactions = 0;
		uint64_t highestPurchasePrice = 0;
		uint64_t lowestPurchasePrice = 0;

		if (purchaseStatsCount > 0) {
			totalPurchaseTransactions = msg.getU32();
			highestPurchasePrice = msg.getU64();
			lowestPurchasePrice = msg.getU64();
		}

		// Estatisticas de venda (jogadores vendendo este item)
		uint32_t saleStatsCount = msg.getU32();
		uint64_t totalSaleTransactions = 0;
		uint64_t highestSalePrice = 0;
		uint64_t lowestSalePrice = 0;

		if (saleStatsCount > 0) {
			totalSaleTransactions = msg.getU32();
			highestSalePrice = msg.getU64();
			lowestSalePrice = msg.getU64();
		}

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		std::string itemNameDatabase = db.getItemName(itemId);

		// Tracker capture — estatisticas de preco do item
		ttrace::web::captureMarketEvent({2, itemId, itemNameDatabase, static_cast<uint32_t>(totalPurchaseTransactions),
		                                 static_cast<uint32_t>(totalSaleTransactions), highestPurchasePrice,
		                                 highestSalePrice});

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- itemId: {} (itemNameDatabase: '{}'), tier: {}, descriptions: {} | "
			                       "\n--- purchases: {} (high: {}, low: {}), sales: {} (high: {}, low: {})",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), itemId,
			                       itemNameDatabase, tier.has_value() ? std::to_string(*tier) : "n/a", descriptionCount,
			                       totalPurchaseTransactions, highestPurchasePrice, lowestPurchasePrice,
			                       totalSaleTransactions, highestSalePrice, lowestSalePrice);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

// SERVER_MARKET_BROWSE // 0xF9 // 249
// type U8 (MarketRequest_t):
//   MARKETREQUEST_OWN_HISTORY = 1
//   MARKETREQUEST_OWN_OFFERS  = 2
//   MARKETREQUEST_ITEM_BROWSE = 3
// ITEM_BROWSE: U16 itemId + [U8 tier if classified] + offers(timestamp+counter+amount+price+name)
// OWN_OFFERS:  offers(timestamp+counter+itemId+[tier]+amount+price)
// OWN_HISTORY: offers(timestamp+counter+itemId+[tier]+amount+price+state)
void serverSendMarketBrowse(NetworkMessage& msg, bool printLog = true) {
	try {
		using ttrace::protocol::enums::MarketRequest_t;

		auto& db = ttrace::protocol::items::ItemDatabase::getInstance();
		uint8_t type = msg.getU8();

		if (type == MarketRequest_t::MARKETREQUEST_OWN_OFFERS) {
			uint32_t buyCount = msg.getU32();
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- type: {} (OWN_OFFERS), buyOffers: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), type,
				                       buyCount);
			}

			for (uint32_t i = 0; i < buyCount; ++i) {
				const uint32_t timestamp = msg.getU32();
				const uint16_t counter = msg.getU16();
				const uint16_t itemId = msg.getU16();
				uint8_t tier = 0;
				if (db.getUpgradeClassification(itemId) > 0) {
					tier = msg.getU8();
				}
				const uint16_t amount = msg.getU16();
				const uint64_t price = msg.getU64();
				if (printLog) {
					GreenLog log;
					log.out << std::format("  [Buy {}] timestamp: {}, counter: {}, itemId: {}, tier: {}, amount: {}, price: {}",
					                       i, timestamp, counter, itemId, tier, amount, price);
				}
			}

			uint32_t sellCount = msg.getU32();
			for (uint32_t i = 0; i < sellCount; ++i) {
				const uint32_t timestamp = msg.getU32();
				const uint16_t counter = msg.getU16();
				const uint16_t itemId = msg.getU16();
				uint8_t tier = 0;
				if (db.getUpgradeClassification(itemId) > 0) {
					tier = msg.getU8();
				}
				const uint16_t amount = msg.getU16();
				const uint64_t price = msg.getU64();
				if (printLog) {
					GreenLog log;
					log.out << std::format("  [Sell {}] timestamp: {}, counter: {}, itemId: {}, tier: {}, amount: {}, price: {}",
					                       i, timestamp, counter, itemId, tier, amount, price);
				}
			}

		} else if (type == MarketRequest_t::MARKETREQUEST_OWN_HISTORY) {
			uint32_t buyCount = msg.getU32();
			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- type: {} (OWN_HISTORY), buyOffers: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), type,
				                       buyCount);
			}

			for (uint32_t i = 0; i < buyCount; ++i) {
				const uint32_t timestamp = msg.getU32();
				const uint16_t counter = msg.getU16();
				const uint16_t itemId = msg.getU16();
				uint8_t tier = 0;
				if (db.getUpgradeClassification(itemId) > 0) {
					tier = msg.getU8();
				}
				const uint16_t amount = msg.getU16();
				const uint64_t price = msg.getU64();
				const uint8_t state = msg.getU8();
				if (printLog) {
					GreenLog log;
					log.out << std::format(
					    "  [Buy {}] timestamp: {}, counter: {}, itemId: {}, tier: {}, amount: {}, price: {}, state: {}", i,
					    timestamp, counter, itemId, tier, amount, price, state);
				}
			}

			uint32_t sellCount = msg.getU32();
			for (uint32_t i = 0; i < sellCount; ++i) {
				const uint32_t timestamp = msg.getU32();
				const uint16_t counter = msg.getU16();
				const uint16_t itemId = msg.getU16();
				uint8_t tier = 0;
				if (db.getUpgradeClassification(itemId) > 0) {
					tier = msg.getU8();
				}
				const uint16_t amount = msg.getU16();
				const uint64_t price = msg.getU64();
				const uint8_t state = msg.getU8();
				if (printLog) {
					GreenLog log;
					log.out << std::format(
					    "  [Sell {}] timestamp: {}, counter: {}, itemId: {}, tier: {}, amount: {}, price: {}, state: {}", i,
					    timestamp, counter, itemId, tier, amount, price, state);
				}
			}

		} else {  // MarketRequest_t::MARKETREQUEST_ITEM_BROWSE
			// Navegacao de itens
			uint16_t itemId = msg.getU16();
			uint8_t tier = 0;
			if (db.getUpgradeClassification(itemId) > 0) {
				tier = msg.getU8();
			}

			uint32_t buyCount = msg.getU32();
			std::string itemNameDatabase = db.getItemName(itemId);

			if (printLog) {
				GreenLog log;
				log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
				                       "\n--- type: {} (ITEM_BROWSE), itemId: {} ('{}'), tier: {}, buyOffers: {}",
				                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), type,
				                       itemId, itemNameDatabase, tier, buyCount);
			}

			uint64_t bestBuyPrice = 0;
			for (uint32_t i = 0; i < buyCount; ++i) {
				const uint32_t timestamp = msg.getU32();
				const uint16_t counter = msg.getU16();
				const uint16_t amount = msg.getU16();
				const uint64_t price = msg.getU64();
				const std::string playerName = msg.getString();
				if (price > bestBuyPrice)
					bestBuyPrice = price;
				if (printLog) {
					GreenLog log;
					log.out << std::format("  [Buy {}] timestamp: {}, counter: {}, amount: {}, price: {}, player: '{}'", i,
					                       timestamp, counter, amount, price, playerName);
				}
			}

			uint32_t sellCount = msg.getU32();
			uint64_t bestSellPrice = 0;
			for (uint32_t i = 0; i < sellCount; ++i) {
				const uint32_t timestamp = msg.getU32();
				const uint16_t counter = msg.getU16();
				const uint16_t amount = msg.getU16();
				const uint64_t price = msg.getU64();
				const std::string playerName = msg.getString();
				if (bestSellPrice == 0 || price < bestSellPrice)
					bestSellPrice = price;
				if (printLog) {
					GreenLog log;
					log.out << std::format("  [Sell {}] timestamp: {}, counter: {}, amount: {}, price: {}, player: '{}'", i,
					                       timestamp, counter, amount, price, playerName);
				}
			}

			// Tracker capture — ofertas de compra/venda do item
			ttrace::web::captureMarketEvent({1, itemId, itemNameDatabase, buyCount, sellCount, bestBuyPrice, bestSellPrice});
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendModalDialog(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t dialogId = msg.getU32();
		std::string title = msg.getString();
		std::string message = msg.getString();

		uint8_t buttonCount = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- dialogId: {}, message: '{}', buttonCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), dialogId,
			                       message, buttonCount);
		}

		for (auto i = 0; i < buttonCount; ++i) {
			std::string buttonText = msg.getString();
			uint8_t buttonId = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- [{}] buttonText: '{}' (buttonId = {})", i + 1, buttonText, buttonId);
			}
		}

		uint8_t choiceCount = msg.getU8();
		if (printLog) {
			GreenLog log;
			log.out << std::format("---- choiceCount = {}", choiceCount);
		}

		for (auto i = 0; i < choiceCount; ++i) {
			std::string choiceText = msg.getString();
			uint8_t choiceId = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- [{}] choiceText: '{}' (choiceId = {})", i + 1, choiceText, choiceId);
			}
		}

		// Referencia: otclient/src/client/protocolgameparse.cpp:3629 (parseModalDialog)
		// Ordem dos botoes: > 970 escapeButton,enterButton / <= 970 enterButton,escapeButton
		const auto protocolVersion = static_cast<uint16_t>(msg.getProtocolVersion());
		uint8_t escapeButton = 0;
		uint8_t enterButton = 0;
		if (protocolVersion > 970) {
			escapeButton = msg.getU8();
			enterButton = msg.getU8();
		} else {
			enterButton = msg.getU8();
			escapeButton = msg.getU8();
		}

		uint8_t priorityCount = msg.getU8();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- escapeButton: {}, enterButton: {}, priorityCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), escapeButton,
			                       enterButton, priorityCount);
		}

		for (auto i = 0; i < priorityCount; ++i) {
			uint8_t priorityIdx = msg.getU8();
			uint8_t priorityVal = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- [{}] priorityIdx: {}, priorityVal: {}", i + 1, priorityIdx, priorityVal);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendStore(NetworkMessage& msg, bool printLog = true) {
	try {
		uint16_t categoryCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- categories: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(),
			                       categoryCount);
		}

		for (int i = 0; i < categoryCount; ++i) {
			std::string categoryName = msg.getString();
			uint8_t state = msg.getU8();  // 0 = None, 1 = New, 2 = Sale, 3 = Timed

			uint8_t iconCount = msg.getU8();
			std::vector<std::string> icons;
			icons.reserve(iconCount);
			for (int j = 0; j < iconCount; ++j) {
				icons.emplace_back(msg.getString());
			}

			std::string parentCategory = msg.getString();  // empty string if no parent

			if (printLog) {
				GreenLog log;
				log.out << std::format("- [{}] categoryName = '{}', state = {}, iconCount = {}, parent = '{}'", i + 1,
				                       categoryName, state, iconCount, parentCategory);
				for (int j = 0; j < static_cast<int>(icons.size()); ++j) {
					log.out << std::format("\n    icon[{}] = '{}'", j, icons[j]);
				}
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendStoreOffers(NetworkMessage& msg, bool printLog = true) {
	try {
		std::string categoryName = msg.getString();
		uint32_t redirectId = msg.getU32();
		uint8_t windowType = msg.getU8();
		uint8_t collectionsSize = msg.getU8();
		std::vector<std::string> collectionNames;
		collectionNames.reserve(collectionsSize);
		for (int i = 0; i < collectionsSize; ++i) {
			collectionNames.emplace_back(msg.getString());
		}

		uint16_t unknownAfterCollections = msg.getU16();  // sempre 0 nas capturas
		uint16_t disableReasonsCount = msg.getU16();
		std::vector<std::string> disableReasons;
		disableReasons.reserve(disableReasonsCount);
		for (uint16_t i = 0; i < disableReasonsCount; ++i) {
			disableReasons.emplace_back(msg.getString());
		}

		uint16_t offerGroupCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- categoryName: '{}' redirectId: {} windowType: {} collectionsSize: {}"
			                       "\n--- unknownAfterCollections: {} disableReasonsCount: {} offerGroupCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), categoryName,
			                       redirectId, windowType, collectionsSize, unknownAfterCollections, disableReasonsCount,
			                       offerGroupCount);
			for (int i = 0; i < static_cast<int>(collectionNames.size()); ++i) {
				log.out << std::format("\n    collection[{}] = '{}'", i, collectionNames[i]);
			}
			for (int i = 0; i < static_cast<int>(disableReasons.size()); ++i) {
				log.out << std::format("\n    disableReason[{}] = '{}'", i, disableReasons[i]);
			}
		}

		for (int i = 0; i < offerGroupCount; ++i) {
			std::string offerName = msg.getString();
			uint8_t subOfferCount = msg.getU8();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- [{}] offerName = '{}', subOffers = {}", i + 1, offerName, subOfferCount);
			}

			// Nota: sendOfferDescription (0xEA) e enviado separadamente por grupo de oferta, nao inline aqui

			for (int j = 0; j < subOfferCount; ++j) {
				uint32_t offerId = msg.getU32();
				uint16_t count = msg.getU16();
				uint32_t price = msg.getU32();
				uint8_t coinType = msg.getU8();  // 0 = Coin, 1 = Transferable

				uint8_t disabled = msg.getU8();
				uint8_t disabledReasonCount = 0;
				uint16_t disabledReasonIndex = 0;
				if (disabled == 1) {
					disabledReasonCount = msg.getU8();
					disabledReasonIndex = msg.getU16();
				}

				uint8_t state = msg.getU8();  // 0=None, 1=New, 2=Sale, 3=Timed
				uint32_t saleValidUntil = 0;
				uint32_t saleBasePrice = 0;
				if (state == 2) {  // STATE_SALE
					saleValidUntil = msg.getU32();
					saleBasePrice = msg.getU32();
				}

				if (printLog) {
					GreenLog log;
					log.out << std::format(
					    "    sub[{}] offerId = {}, count = {}, price = {}, coinType = {}, disabled = {}, state = {}", j + 1,
					    offerId, count, price, coinType, disabled, state);
					if (disabled == 1) {
						log.out << std::format(", disabledReasonIdx = {}", disabledReasonIndex);
					}
					if (state == 2) {
						log.out << std::format(", saleValidUntil = {}, saleBasePrice = {}", saleValidUntil, saleBasePrice);
					}
				}
			}

			// Tipo de exibicao
			uint8_t displayType = msg.getU8();  // 0=NONE, 1=MOUNT, 2=OUTFIT, 3=ITEM, 4=HIRELING
			if (displayType == 0) {             // SHOW_NONE
				std::string icon = msg.getString();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    display: SHOW_NONE icon = '{}'", icon);
				}
			} else if (displayType == 1) {  // SHOW_MOUNT
				uint16_t mountClientId = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    display: SHOW_MOUNT mountClientId = {}", mountClientId);
				}
			} else if (displayType == 2) {  // SHOW_OUTFIT
				uint16_t outfitLookType = msg.getU16();
				uint8_t lookHead = msg.getU8();
				uint8_t lookBody = msg.getU8();
				uint8_t lookLegs = msg.getU8();
				uint8_t lookFeet = msg.getU8();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    display: SHOW_OUTFIT lookType = {}, head = {}, body = {}, legs = {}, feet = {}",
					                       outfitLookType, lookHead, lookBody, lookLegs, lookFeet);
				}
			} else if (displayType == 3) {  // SHOW_ITEM
				uint16_t itemType = msg.getU16();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    display: SHOW_ITEM itemType = {}", itemType);
				}
			} else if (displayType == 4) {  // SHOW_HIRELING
				uint8_t sex = msg.getU8();
				uint16_t maleLookType = msg.getU16();
				uint16_t femaleLookType = msg.getU16();
				uint8_t lookHead = msg.getU8();
				uint8_t lookBody = msg.getU8();
				uint8_t lookLegs = msg.getU8();
				uint8_t lookFeet = msg.getU8();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    display: SHOW_HIRELING sex = {}, maleLook = {}, femaleLook = {}, head = {}, body "
					                       "= {}, legs = {}, feet = {}",
					                       sex, maleLookType, femaleLookType, lookHead, lookBody, lookLegs, lookFeet);
				}
			}

			uint8_t tryOnType = msg.getU8();
			std::string collection = msg.getString();
			uint16_t popularityScore = msg.getU16();
			uint32_t stateNewUntil = msg.getU32();
			uint8_t configurable = msg.getU8();
			uint16_t productsCapacity = msg.getU16();

			if (printLog) {
				GreenLog log;
				log.out << std::format(
				    "    tryOnType = {}, collection = {}, popularity = {}, newUntil = {}, configurable = {}, capacity = {}",
				    tryOnType, collection, popularityScore, stateNewUntil, configurable, productsCapacity);
			}
		}

		// Categoria Home tem banners no final
		if (categoryName == "Home") {
			uint8_t bannerCount = msg.getU8();
			if (printLog) {
				GreenLog log;
				log.out << std::format("--- bannerCount: {}", bannerCount);
			}
			for (int i = 0; i < bannerCount; ++i) {
				std::string bannerImage = msg.getString();
				uint8_t bannerType = msg.getU8();
				uint32_t bannerOfferId = msg.getU32();
				uint8_t bannerUnknown1 = msg.getU8();
				uint8_t bannerUnknown2 = msg.getU8();
				if (printLog) {
					GreenLog log;
					log.out << std::format("    banner[{}] image = '{}', type = {}, offerId = {}, u1 = {}, u2 = {}", i,
					                       bannerImage, bannerType, bannerOfferId, bannerUnknown1, bannerUnknown2);
				}
			}
			uint8_t bannerDelay = msg.getU8();
			if (printLog) {
				GreenLog log;
				log.out << std::format("--- bannerDelay: {}", bannerDelay);
			}
		}

		// Categoria Search tem byte extra no final
		if (categoryName == "Search") {
			uint8_t tooManyResults = msg.getU8();
			if (printLog) {
				GreenLog log;
				log.out << std::format("--- tooManySearchResults: {}", tooManyResults);
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendStoreTransactionHistory(NetworkMessage& msg, bool printLog = true) {
	try {
		uint32_t currentPage = msg.getU32();
		uint32_t totalPages = msg.getU32();
		uint16_t entryCount = msg.getU16();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- currentPage: {}, totalPages: {}, entryCount: {}",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), currentPage,
			                       totalPages, entryCount);
		}

		for (int i = 0; i < entryCount; ++i) {
			uint32_t timestamp = msg.getU32();
			uint8_t productType = msg.getU8();
			uint32_t coinChange = msg.getU32();
			std::string description = msg.getString();

			if (printLog) {
				GreenLog log;
				log.out << std::format("- [{}] timestamp = {}, productType = {}, coinChange = {}, description = '{}'", i + 1,
				                       timestamp, productType, coinChange, description.substr(0, 30));
			}
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

void serverSendStoreCompletePurchase(NetworkMessage& msg, bool printLog = true) {
	try {
		const uint8_t result = msg.getU8();
		std::string message = msg.getString();

		if (printLog) {
			GreenLog log;
			log.out << std::format("[SERVER] Opcode: 0x{:02X} ({}) - {}"
			                       "\n--- result: {}, message: '{}'",
			                       msg.getOpcode(), static_cast<unsigned>(msg.getOpcode()), msg.getOpcodeName(), result,
			                       message);
		}

	} catch (const std::exception& e) {
		logException(msg, e);
	}
}

uint32_t readServerPacket(uint16_t protocolVersion, std::span<const uint8_t> payload, size_t currentPacketOffset = 0,
                          std::span<const uint8_t> fullMessage = {}) {
	NetworkMessage msg(protocolVersion, payload, currentPacketOffset, fullMessage);

	uint8_t opcode = msg.getU8();
	msg.setOpcode(opcode);
	msg.setOpcodeName(magic_enum::enum_name(static_cast<ServerOpcode>(opcode)));
	ttrace::protocol::TrafficStats::instance().recordPacket(ttrace::protocol::PacketDirection::Server);

	// Verificar se o log esta habilitado para este opcode
	bool printLog = ttrace::protocol::enums::isServerOpcodeLoggingEnabled(opcode);

	// Iniciar captura da saida do log do parser para o dashboard web
	ttrace::web::startCapture();

	switch (opcode) {
	case static_cast<uint8_t>(ServerOpcode::SERVER_LOGIN_OR_PENDING_STATE):
		serverSendLoginOrPendingState(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_GM_ACTIONS):
		serverSendGmActions(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_ENTER_GAME):
		serverSendEnterGame(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_UPDATE_NEEDED):
		serverSendUpdateNeeded(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_LOGIN_ERROR):
		serverSendLoginError(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_LOGIN_WAIT):
		serverSendLoginWait(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_LOGIN_SUCCESS):
		serverSendLoginSuccess(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SESSION_END):
		serverSendSessionEnd(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_STORE_BUTTON_INDICATORS):
		serverSendStoreButtonIndicators(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_BUG_REPORT):
		serverSendBugReport(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MULTI_OFFLINE_TRAINING_DIALOG):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_PING_BACK):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_PING):
		parseNoPayload(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_LOGIN_CHALLENGE):
		serverSendLoginChallenge(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_DEATH):
		serverSendDeath(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SUPPLY_STASH):
		serverSendSupplyStash(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SPECIAL_CONTAINER):
		serverSendSpecialContainer(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_PARTY_ANALYZER):
		serverSendPartyAnalyzer(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_TEAM_FINDER_LEADER):
		serverSendTeamFinderLeader(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_TEAM_FINDER_LIST):
		serverSendTeamFinderList(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_EXTENDED_OPCODE):
		serverSendExtendedOpcode(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CHANGE_MAP_AWARE_RANGE):
		serverSendChangeMapAwareRange(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_ATTACHED_EFFECT):
		serverSendAttachedEffect(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_DETACH_EFFECT):
		serverSendDetachEffect(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CREATURE_SHADER):
		serverSendCreatureShader(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MAP_SHADER):
		serverSendMapShader(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CREATURE_TYPING):
		serverSendCreatureTyping(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_FEATURES):
		serverSendFeatures(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_FLOOR_DESCRIPTION):
		serverSendFloorDescription(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_TASK_BOARD):
		serverSendTaskBoard(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_WEAPON_PROFICIENCY_EXPERIENCE):
		serverSendWeaponProficiencyExperience(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_IMBUEMENT_DURATIONS):
		serverSendImbuementDurations(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_PASSIVE_COOLDOWN):
		serverSendPassiveCooldown(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_OPEN_WHEEL):
		serverSendOpenWheel(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_BOSSTIARY_DATA):
		serverSendBosstiaryData(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_BOSSTIARY_SLOTS):
		serverSendBosstiarySlots(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_CLIENT_CHECK):
		serverSendClientCheck(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MAP_DESCRIPTION):
		serverSendMapDescription(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MAP_MOVE_NORTH):
		serverSendMapMoveNorth(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MAP_MOVE_EAST):
		serverSendMapMoveEast(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MAP_MOVE_SOUTH):
		serverSendMapMoveSouth(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MAP_MOVE_WEST):
		serverSendMapMoveWest(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_UPDATE_TILE):
		serverSendUpdateTile(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_TILE_ADD_THING):
		serverSendileAddThing(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_TILE_UPDATE_THING):
		serverSendTileUpdateThing(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_TILE_REMOVE_THING):
		serverSendTileRemoveThing(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MOVE_CREATURE):
		serverSendMoveCreature(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_OPEN_CONTAINER):
		serverSendOpenContainer(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CLOSE_CONTAINER):
		serverSendCloseContainer(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CREATE_CONTAINER):
		serverSendCreateContainer(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CHANGE_IN_CONTAINER):
		serverSendChangeInContainer(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_DELETE_IN_CONTAINER):
		serverSendDeleteInContainer(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_BOSSTIARY_INFO):
		serverSendBosstiaryInfo(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SCREENSHOT_AND_BANNER):
		serverSendScreenshotAndBanner(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_ITEM_INSPECTION):
		serverSendItemInspection(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_INSPECTION_STATE):
		serverSendInspectionState(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SET_INVENTORY):
		serverSendInventorySet(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_DELETE_INVENTORY):
		serverSendInventoryDelete(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_OPEN_NPC_TRADE):
		serverSendOpenNpcTrade(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_PLAYER_GOODS):
		serverSendPlayerGoods(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CLOSE_NPC_TRADE):
		serverSendCloseNpcTrade(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_OWN_TRADE):
		serverSendOwnTrade(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_COUNTER_TRADE):
		serverSendCounterTrade(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CLOSE_TRADE):
		serverSendCloseTrade(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_WORLD_LIGHT):
		serverSendWorldLight(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MAGIC_EFFECT):
		serverSendMagicEffect(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_ANIMATED_TEXT):
		serverSendAnimatedText(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_START_AND_STOP_MUSIC):
		serverSendStartAndStopMusic(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_FORGING_DATA):
		serverSendForgingData(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_TRAPPERS):
		serverSendTrappers(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_BROWSE_FORGE_HISTORY):
		serverSendBrowseForgeHistory(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CLOSE_FORGE_WINDOW):
		serverSendCloseForgeWindow(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_FORGE_RESULT):
		serverSendForgeResult(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CREATURE_UPDATE_INFO):
		serverSendCreatureUpdateInfo(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CREATURE_DATA):
		serverSendCreatureData(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CREATURE_LIGHT):
		serverSendCreatureLight(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CREATURE_OUTFIT):
		serverSendCreatureOutfit(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CREATURE_SPEED):
		serverSendCreatureSpeed(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CREATURE_SKULL):
		serverSendCreatureSkull(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CREATURE_SHIELD):
		serverSendCreatureShield(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CREATURE_WALKTHROUGH):
		serverSendCreatureWalkthrough(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CREATURE_SQUARE):
		serverSendCreatureSquare(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_PLAYER_HELPERS):
		serverSendPlayerHelpers(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CREATURE_TYPE):
		serverSendCreatureType(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_EDIT_TEXT):
		serverSendEditText(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_EDIT_LIST):
		serverSendEditList(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_GAME_NEWS):
		serverSendGameNews(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_DEPOT_SEARCH_DETAIL):
		serverSendDepotSearchDetail(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CLOSE_DEPOT_SEARCH):
		serverSendCloseDepotSearch(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_BLESS_DIALOG):
		serverSendBlessDialog(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_BLESSINGS):
		serverSendBlessings(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_PRESET):
		serverSendPreset(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_PREMIUM_TRIGGER):
		serverSendPremiumTrigger(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_PLAYER_DATA_BASIC):
		serverSendPlayerDataBasic(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_PLAYER_STATS):
		serverSendPlayerStats(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_PLAYER_SKILLS):
		serverSendPlayerSkills(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_PLAYER_FLAGS):
		serverSendPlayerFlags(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CANCEL_ATTACK):
		serverSendCancelAttack(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SPELL_DELAY):
		serverSendSpellDelay(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SPELL_GROUP_DELAY):
		serverSendSpellGroupDelay(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MULTI_USE_DELAY):
		serverSendMultiUseDelay(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_FIGHT_MODES):
		serverSendFightModes(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SET_STORE_DEEP_LINK):
		serverSendSetStoreDeepLink(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_RESTING_AREA_STATE):
		serverSendRestingAreaState(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_TALK):
		serverSendTalk(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_NPC_DIALOG_OPTIONS):
		serverSendNpcDialogOptions(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CHANNELS_DIALOG):
		serverSendChannelsDialog(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CHANNEL):
		serverSendChannel(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_OPEN_PRIVATE_CHANNEL):
		serverSendOpenPrivateChannel(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_RULE_VIOLATION_CHANNEL):
		serverSendRuleViolationChannel(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_EXPERIENCE_TRACKER):
		serverSendExperienceTracker(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_GOLDEN_OUTFIT_MEMORIAL):
		serverSendGoldenOutfitMemorial(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_HIGHSCORES):
		serverSendHighscores(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CREATE_PRIVATE_CHANNEL):
		serverSendCreatePrivateChannel(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CLOSE_PRIVATE):
		serverSendClosePrivate(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_TEXT_MESSAGE):
		serverSendTextMessage(msg, printLog);
		break;
	case static_cast<uint8_t>(ServerOpcode::SERVER_CANCEL_WALK):
		serverSendCancelWalk(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_WALK_WAIT):
		serverSendWalkWait(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_UNJUSTIFIED_STATS):
		serverSendUnjustifiedStats(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_PVP_SITUATIONS):
		serverSendPvpSituations(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_BESTIARY_REFRESH_TRACKER):
		serverSendBestiaryRefreshTracker(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SOUL_SEALS_WINDOW):
		serverSendSoulSealsWindow(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_TASK_HUNTING_DATA):
		serverSendTaskHuntingData(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_BOSSTIARY_COOLDOWN_TIMER):
		serverSendBosstiraryCooldownTimer(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_FLOOR_CHANGE_UP):
		serverSendFloorChangeUp(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_FLOOR_CHANGE_DOWN):
		serverSendFloorChangeDown(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_LOOT_CONTAINERS):
		serverSendLootContainers(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MONK_STATUS):
		serverSendMonkStatus(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MONSTER_PODIUM_WINDOW):
		serverSendMonsterPodiumWindow(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CYCLOPEDIA_HOUSE_AUCTION_MESSAGE):
		serverSendCyclopediaHouseAuction(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_WEAPON_PROFICIENCY_INFO):
		serverSendWeaponProficiencyInfo(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_TOURNAMENT_LEADERBOARD):
		serverSendTournamentLeaderboard(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CYCLOPEDIA_HOUSES_INFO):
		serverSendCyclopediaHousesInfo(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CYCLOPEDIA_HOUSE_LIST):
		serverSendCyclopediaHouseList(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CHOOSE_OUTFIT):
		serverSendChooseOutfit(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_UPDATE_EXIVA_SETTINGS):
		serverSendUpdateExivaSettings(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_UPDATE_IMPACT_TRACKER):
		serverSendUpdateImpactTracker(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_ITEMS_PRICE):
		serverSendItemsPrice(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_UPDATE_SUPPLY_TRACKER):
		serverSendUpdateSupplyTracker(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_UPDATE_LOOT_TRACKER):
		serverSendUpdateLootTracker(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_QUEST_TRACKER):
		serverSendQuestTracker(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_KILL_TRACKER):
		serverSendKillTracker(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_VIP_ADD):
		serverSendVipAdd(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_VIP_STATE):
		serverSendVipState(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_VIP_LOGOUT):
		serverSendVipLogout(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_BESTIARY_RACES):
		serverSendBestiaryRaces(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_BESTIARY_OVERVIEW):
		serverSendBestiaryOverview(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_BESTIARY_MONSTER_DATA):
		serverSendBestiaryMonsterData(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_BESTIARY_CHARMS_DATA):
		serverSendBestiaryCharmsData(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_BESTIARY_ENTRY_CHANGED):
		serverSendBestiaryEntryChanged(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CYCLOPEDIA_CHARACTER_INFO_DATA):
		serverSendCyclopediaCharacterInfo(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_HIRELING_NAME_CHANGE):
		serverSendHirelingNameChange(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_TUTORIAL):
		serverSendTutorial(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CYCLOPEDIA_MAP_DATA):
		serverSendCyclopediaMapData(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_DAILY_REWARD_COLLECTION_STATE):
		serverSendDailyRewardCollectionState(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_COIN_BALANCE):
		serverSendCoinBalance(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_STORE_ERROR):
		serverSendStoreError(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_REQUEST_PURCHASE_DATA):
		serverSendRequestPurchaseData(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_OPEN_REWARD_WALL):
		serverSendOpenRewardWall(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_DAILY_REWARD):
		serverSendDailyReward(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_REWARD_HISTORY):
		serverSendRewardHistory(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_BOSSTIARY_ENTRY_CHANGED):
		serverSendBosstiaryEntryChanged(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_PREY_TIME_LEFT):
		serverSendPreyTimeLeft(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_PREY_DATA):
		serverSendPreyData(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_PREY_REROLL_PRICE):
		serverSendPreyRerollPrice(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_SHOW_DESCRIPTION):
		serverSendShowDescription(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_IMBUEMENT_WINDOW):
		serverSendImbuementWindow(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_CLOSE_IMBUEMENT_WINDOW):
		serverSendCloseImbuementWindow(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_SEND_ERROR):
		serverSendError(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_RESOURCE_BALANCE):
		serverSendResourceBalance(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_TIBIA_TIME):
		serverSendTibiaTime(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_QUEST_LIST):
		serverSendQuestList(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_QUEST_LINE):
		serverSendQuestLine(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_COIN_BALANCE_UPDATING):
		serverSendCoinBalanceUpdating(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_CHANNEL_EVENT):
		serverSendChannelEvent(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_ITEM_INFO):
		serverSendItemInfo(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_PLAYER_INVENTORY):
		serverSendPlayerInventory(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MARKET_ENTER):
		serverSendMarketEnter(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MARKET_LEAVE):
		serverSendMarketLeave(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MARKET_DETAIL):
		serverSendMarketDetail(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MARKET_BROWSE):
		serverSendMarketBrowse(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_MODAL_DIALOG):
		serverSendModalDialog(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_STORE):
		serverSendStore(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_STORE_OFFERS):
		serverSendStoreOffers(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_STORE_TRANSACTION_HISTORY):
		serverSendStoreTransactionHistory(msg, printLog);
		break;

	case static_cast<uint8_t>(ServerOpcode::SERVER_STORE_COMPLETE_PURCHASE):
		serverSendStoreCompletePurchase(msg, printLog);
		break;

	default: {
		// Opcode desconhecido: nao da para saber onde ele termina, entao o restante da
		// mensagem (opcode incluso) vira uma entrada "unknown" em hex, sem adivinhar tamanho.
		const size_t remainingBytes = payload.size();
		ttrace::protocol::UnknownOpcodeStats::instance().record(ttrace::protocol::PacketDirection::Server, opcode,
		                                                        remainingBytes);

		if constexpr (ttrace::utils::constants::PACKET_LOGGING_ENABLED) {
			YellowLog log;
			log.out << std::format("[SERVER] Unknown opcode: 0x{:02X} ({}) - {} bytes restantes da mensagem exibidos "
			                       "em hex, sem interpretacao",
			                       opcode, static_cast<unsigned>(opcode), remainingBytes);
		}

		ttrace::web::stopCapture();
		if (ttrace::web::g_packetNotifier) {
			ttrace::web::g_packetNotifier(
			    "server", opcode, ttrace::protocol::unknownOpcodeName(opcode), remainingBytes, payload.data(), payload.size(),
			    std::format("[SERVER] Unknown\nOpcode desconhecido 0x{:02X} ({})\n{} bytes restantes da mensagem, sem "
			                "interpretacao",
			                opcode, static_cast<unsigned>(opcode), remainingBytes));
		}
		return static_cast<uint32_t>(remainingBytes);
	}
	}

	// Parar captura e notificar dashboard web (apenas para opcodes com log habilitado em ServerOpcodeConfig)
	std::string summary = ttrace::web::stopCapture();
	if (ttrace::web::g_packetNotifier && ttrace::protocol::enums::isServerOpcodeLoggingEnabled(opcode)) {
		ttrace::web::g_packetNotifier("server", opcode, std::string(msg.getOpcodeName()), msg.getBufferPosition(),
		                              payload.data(), payload.size(), summary);
	}

	return static_cast<uint32_t>(msg.getBufferPosition());
}

}  // namespace
