#include <map>
#include <spdlog/spdlog.h>
#include <string_view>

#include "extractor/Extractor.hpp"
#include "protocol/OtcrExtras.hpp"
#include "protocol/enums/ProtocolDefinitions.hpp"
#include "protocol/enums/ServerOpcodes.hpp"
#include "protocol/items/ItemDatabase.hpp"
#include "protocol/parsers/NetworkMessage.hpp"
#include "utils/Constants.hpp"

namespace ttrace::extractor {

using ttrace::protocol::enums::CreatureInstanceType;
using ttrace::protocol::enums::CreatureTypeEnums;
using ttrace::protocol::enums::ServerOpcode;
using ttrace::protocol::items::ItemDatabase;
using ttrace::protocol::parsers::NetworkMessage;
using ttrace::utils::constants::CREATURE_TYPE_MONSTER;
using ttrace::utils::constants::CREATURE_TYPE_NPC;
using ttrace::utils::constants::CREATURE_TYPE_PLAYER;
using ttrace::utils::constants::CREATURE_TYPE_SUMMON_OTHER;
using ttrace::utils::constants::CREATURE_TYPE_SUMMON_OWN;
using ttrace::utils::constants::EMPTY_ITEM_ID;
using ttrace::utils::constants::INVALID_ITEM_ID;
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

// [SYNC] getTileDescription em ServerPackets
int Extractor::extractGetTileDescription(NetworkMessage& msg, const Position& position) {
	// CRITICO: Limpa o tile antes de ler nova descricao
	// Quando o servidor envia multiplos pacotes MAP_DESCRIPTION (ex: mudando de andar),
	// o mesmo tile pode ser descrito varias vezes. Devemos limpar objetos antigos
	// para evitar duplicacao.
	Field* field = m_worldMap.getField(position);
	if (field) {
		field->clear();
		spdlog::debug("[Extractor] Cleared tile at ({},{},{}) before reading new description", position.x, position.y,
		              position.z);
	}

	for (auto stackPos = 0; stackPos < 256; ++stackPos) {
		// Marcador de fim de tile (0xFF00 - 0xFFFF)
		if (msg.peekU16() >= 0xff00) {
			return msg.getU16() & 0xff;
		}

		// Limite de seguranca: tiles nao devem ter mais de 10 objetos
		if (stackPos > 10) {
			spdlog::error("[Extractor] extractGetTileDescription: too many things at ({},{},{}), stackPos={}", position.x,
			              position.y, position.z, stackPos);
		}

		// Le objeto (item ou criatura)
		extractGetThing(msg, position, true);

		// g_map.addThing
	}

	return 0;
}

// [SYNC] getFloorDescription em ServerPackets
int Extractor::extractGetFloorDescription(NetworkMessage& msg, int positionX, int positionY, int positionZ, int width,
                                          int height, int offset, int skip) {
	for (auto x = 0; x < width; ++x) {
		for (auto y = 0; y < height; ++y) {
			const Position tilePos(static_cast<uint16_t>(positionX + x + offset),
			                       static_cast<uint16_t>(positionY + y + offset), static_cast<uint8_t>(positionZ));

			if (skip == 0) {
				skip = extractGetTileDescription(msg, tilePos);
			} else {
				// Tile foi pulado (vazio), limpa-lo
				Field* field = m_worldMap.getField(tilePos);
				if (field) {
					field->clear();
					spdlog::debug("[Extractor] Cleared skipped tile at ({},{},{})", tilePos.x, tilePos.y, tilePos.z);
				}
				--skip;
			}
		}
	}

	return skip;
}

// [SYNC] serverSendMapDescription em ServerPackets
void Extractor::extractGetMapDescription(int positionX, int positionY, int positionZ, int width, int height,
                                         NetworkMessage& msg) {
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
		skip = extractGetFloorDescription(msg, positionX, positionY, z, width, height, positionZ - z, skip);
	}
}

// [SYNC] getMapDescription em ServerPackets
void Extractor::extractServerSendMapDescription(NetworkMessage& msg) {
	m_playerPosition = msg.getPosition();

	spdlog::info("[Extractor] Full map received at ({}, {}, {})", m_playerPosition.x, m_playerPosition.y,
	             m_playerPosition.z);
	spdlog::info("[Extractor] Bytes available after reading position: {}", msg.remaining());

	try {
		extractGetMapDescription(m_playerPosition.x - MAP_RANGE_LEFT, m_playerPosition.y - MAP_RANGE_TOP,
		                         m_playerPosition.z, MAP_WIDTH, MAP_HEIGHT, msg);

		spdlog::info("[Extractor] Map parsed. Total tiles: {}", m_worldMap.getFieldCount());
		spdlog::info("[Extractor] Bytes remaining: {}", msg.remaining());
	} catch (const std::exception& e) {
		spdlog::error("[Extractor] ERROR during full map parsing:");
		spdlog::error("[Extractor]   Position: ({}, {}, {})", m_playerPosition.x, m_playerPosition.y, m_playerPosition.z);
		spdlog::error("[Extractor]   Bytes remaining: {}", msg.remaining());
		spdlog::error("[Extractor]   Error: {}", e.what());
		throw;
	}
}

// [SYNC] getItem em ServerPackets
ObjectInstance Extractor::extractGetItem(uint16_t itemId, NetworkMessage& msg) {
	const size_t bytesAvailable = msg.remaining();

	spdlog::debug("[Extractor] extractGetItem({:#06x}) started, bytes available: {}", itemId, bytesAvailable);

	// Se o ID ainda nao foi lido, ler do pacote
	if (itemId == 0) {
		itemId = msg.getU16();
		spdlog::debug("[Extractor] itemId was 0, read from buffer: {:#06x}", itemId);
	}

	// Items vazios ou invalidos nao tem propriedades - retornar imediatamente
	if (itemId == EMPTY_ITEM_ID || itemId == INVALID_ITEM_ID) {
		ObjectInstance obj;
		obj.id = itemId;
		obj.isCreature = false;
		obj.data = 0;
		spdlog::debug("[Extractor] Item {:#06x} (empty/invalid) - read 0 bytes", itemId);
		return obj;
	}

	// Criar objeto base
	ObjectInstance obj;
	obj.id = itemId;
	obj.isCreature = false;
	obj.data = 0;

	// Consultar ItemDatabase para saber as propriedades do item
	auto& db = ItemDatabase::getInstance();

	// Verificar se o item existe no banco de dados
	if (!db.hasItem(itemId)) {
		spdlog::warn("[Extractor] ID do item: {} NAO encontrado no banco de dados! Usando valores padrAo vazios.", itemId);
		if (!db.isLoaded()) {
			spdlog::error("[Extractor] ItemDatabase NAO ESTA CARREGADO! Todos os itens usarAo valores padrAo incorretos!");
		}
		return obj;
	}

	const auto& item = db.getItemDatabase(itemId);

	// Ler dados do item de acordo com suas propriedades, na ordem do Canary AddItem.
	// As flags NAO sao mutuamente exclusivas (ex.: container com tier), cada uma consome seus bytes.

	if (item.stackable) {
		// Items empilhaveis (como moedas, runas, etc): +1 byte (quantidade)
		obj.data = msg.getU8();

	}

	if (item.isFluidContainer || item.isSplash) {
		// Fluids e splashes: +1 byte (tipo do fluido)
		obj.data = msg.getU8();

	}

	if (item.isContainer) {
		bool containerActived = true;
		if (OPENTIBIASERVER_TYPE == "CANARY") {
			const uint8_t peekContainerType = msg.peekU8();
			containerActived = false;
			// enums cadastrados no canary
			if (peekContainerType == 0 || peekContainerType == 2 || peekContainerType == 4 || peekContainerType == 9 ||
			    peekContainerType == 11) {
				containerActived = true;
			} else {
				spdlog::warn("[Extractor][extractGetItem] itemId: {}, no object container in Canary!", itemId);
			}
		}

		if (containerActived) {
			// Containers: +1 byte (tipo) + dados extras dependendo do tipo
			const uint8_t containerType = msg.getU8();

			switch (containerType) {
			case 0:
				break;

			case 1:          // LootContainer
				msg.getU32();  // lootCategoryFlags
				break;

			case 2:          // ContentCounter (quiver/ammunition counter)
				msg.getU32();  // quiverAmount
				break;

			case 3:          // ManagerUnknown
				msg.getU32();  // managerLoot
				msg.getU32();  // managerObtain
				break;

			case 4:
				break;

			case 8:          // Obtain
				msg.getU32();  // obtainObtain
				break;

			case 9:          // Manager
				msg.getU32();  // managerLoot
				msg.getU32();  // managerObtain
				break;

			case 10:
				msg.getU32();
				msg.getU32();
				break;

			case 11:  // Tipo desconhecido (3 uint32)
				msg.getU32();
				msg.getU32();
				msg.getU32();
				break;

			default:
				// Tipo de container desconhecido - nao consome bytes extras
				spdlog::warn("[Extractor][extractGetItem] unknown containerType: {}", containerType);
				break;
			}
		}

	}

	if (item.isPodium) {
		// Podiums: +outfit +mount +direction +visible
		Outfit outfit;
		extractGetOutfit(msg, outfit);
		extractGetMount(msg, outfit);
		msg.getU8();    // lookDirection
		msg.getBool();  // podiumVisible

	}

	if (item.upgradeClassification > 0) {
		// Items com tier: +1 byte
		msg.getU8();  // tier level

	}

	if (item.clockExpire || item.expire || item.expireStop) {
		// Items com expiracao: +5 bytes
		msg.getU32();   // decayTime
		msg.getBool();  // isTimerBrandNew

	}

	if (item.wearOut) {
		// Items com charges: +5 bytes
		msg.getU32();   // charges
		msg.getBool();  // isChargeBrandNew

	}

	if (item.isDecoKit) {
		// DecoKit (TFS): +2 bytes
		msg.getU16();  // decoKitId
	}

	// OTCR: shader do item (feature 101), gravado pelo Canary no fim de todo item
	ttrace::protocol::otcr::readItemExtras(msg);

	// Calcular quantos bytes foram consumidos
	const size_t bytesRemaining = msg.remaining();
	const size_t bytesConsumed = bytesAvailable - bytesRemaining;

	spdlog::debug("[Extractor] extractGetItem({:#06x}) finished, bytes consumed: {}, remaining: {}", itemId,
	              bytesConsumed, bytesRemaining);

	return obj;
}

// [SYNC] getThing em ServerPackets
void Extractor::extractGetThing(NetworkMessage& msg, const Position& pos, bool store) {
	const uint16_t thingId = msg.getU16();
	extractGetThing(thingId, msg, pos, store);
}

// [SYNC] getThing em ServerPackets
void Extractor::extractGetThing(uint16_t thingId, NetworkMessage& msg, const Position& pos, bool store) {
	if (thingId == 0) {
		spdlog::error("[Extractor] extractGetThing: invalid thing id");
		return;
	}

	// Verifica se e criatura ou item baseado no ID
	const bool isCreature = (thingId == CreatureInstanceType::UNKNOWN_CREATURE ||
	                         thingId == CreatureInstanceType::OUTDATED_CREATURE ||
	                         thingId == CreatureInstanceType::CREATURE);

	if (isCreature) {
		// E criatura
		extractGetCreature(thingId, msg, pos, store);
	} else {
		// E item - parsear e adicionar ao mapa
		ObjectInstance obj = extractGetItem(thingId, msg);

		if (store) {
			Field* field = m_worldMap.getOrCreateField(pos);
			if (!field->putObject(obj)) {
				spdlog::warn("[Extractor] Tile at ({},{},{}) is full! Cannot add itemId {}", pos.x, pos.y, pos.z, thingId);
			}
		}
	}
}

// [SYNC] getCreatureIcon em ServerPackets
static void extractGetCreatureIcon(NetworkMessage& msg) {
	const uint8_t iconCount = msg.getU8();

	for (auto i = 0; i < iconCount; ++i) {
		msg.getU8();   // id do icone
		msg.getU8();   // categoria
		msg.getU16();  // contador
	}
}

// Auxiliar: mapear tipo interno de criatura para enum
static CreatureType mapCreatureType(uint8_t type) {
	switch (type) {
	case CREATURE_TYPE_PLAYER:
		return CreatureType::Player;

	case CREATURE_TYPE_NPC:
		return CreatureType::NPC;

	case CREATURE_TYPE_MONSTER:
	case CREATURE_TYPE_SUMMON_OWN:
	case CREATURE_TYPE_SUMMON_OTHER:
		return CreatureType::Monster;

	default:
		return CreatureType::Unknown;
	}
}

// [SYNC] getCreature em ServerPackets
void Extractor::extractGetCreature(uint16_t creatureType, NetworkMessage& msg, const Position& pos, bool store) {
	// Se o tipo ainda nao foi lido, ler do pacote
	if (creatureType == 0) {
		creatureType = msg.getU16();
	}

	uint32_t creatureId = 0;
	uint32_t removeId = 0;
	uint8_t typeInternal = 0;
	std::string creatureName;

	Creature creature;

	// Ramo 1: UNKNOWN_CREATURE ou OUTDATED_CREATURE
	if (creatureType == CreatureInstanceType::UNKNOWN_CREATURE ||
	    creatureType == CreatureInstanceType::OUTDATED_CREATURE) {
		if (creatureType == CreatureInstanceType::OUTDATED_CREATURE) {
			// Criatura ja conhecida pelo cliente - apenas atualizacao
			creatureId = msg.getU32();

			Creature* existing = m_creatures.getCreature(creatureId);
			if (existing) {
				creature = *existing;
				spdlog::debug("[Extractor] OUTDATED_CREATURE: Updating existing creature ID {}", creatureId);
			} else {
				creature = Creature(creatureId);
				// Define posicao de spawn para OUTDATED_CREATURE na primeira vez (nao deve acontecer com frequencia)
				creature.spawnPosition = pos;
				spdlog::debug("[Extractor] OUTDATED_CREATURE: New creature ID {}", creatureId);
			}

		} else if (creatureType == CreatureInstanceType::UNKNOWN_CREATURE) {
			// Criatura nova - cliente ainda nao conhece
			removeId = msg.getU32();
			creatureId = msg.getU32();
			typeInternal = msg.getU8();

			if (typeInternal == CREATURE_TYPE_SUMMON_OWN) {
				msg.getU32();  // masterId
			}

			creatureName = msg.getString();

			spdlog::debug("[Extractor] UNKNOWN_CREATURE: removeId={}, creatureId={}, name='{}', type={}", removeId,
			              creatureId, creatureName, typeInternal);

			if (store && removeId != creatureId) {
				m_creatures.removeCreature(removeId);
				spdlog::debug("[Extractor] Removed creature ID {}", removeId);
			}

			creature = Creature(creatureId);
			creature.name = creatureName;
			creature.type = mapCreatureType(typeInternal);
			// Define posicao de spawn apenas para criaturas novas (primeira vez vista)
			creature.spawnPosition = pos;
		}

		// Campos comuns para OUTDATED e UNKNOWN
		creature.id = creatureId;
		creature.position = pos;
		creature.health = msg.getU8();
		creature.direction = msg.getU8();

		extractGetOutfit(msg, creature.outfit);
		extractGetMount(msg, creature.outfit);
		ttrace::protocol::otcr::readOutfitExtras(msg);

		creature.lightLevel = msg.getU8();
		creature.lightColor = msg.getU8();
		creature.speed = msg.getU16();

		extractGetCreatureIcon(msg);

		creature.skull = msg.getU8();
		creature.shield = msg.getU8();

		// Emblema de guild apenas para UNKNOWN_CREATURE
		if (creatureType != CreatureInstanceType::OUTDATED_CREATURE) {
			creature.emblem = msg.getU8();
		}

		// Campo creatureType2 (tipo adicional/sobrescrita)
		uint8_t type2 = msg.getU8();

		if (type2 == CREATURE_TYPE_SUMMON_OWN) {
			msg.getU32();  // id do mestre da invocacao
		}

		if (type2 == CREATURE_TYPE_PLAYER) {
			msg.getU8();  // id da vocacao
		}

		// Atualizar tipo da criatura se valido
		if (type2 != 0xFF) {
			creature.type = mapCreatureType(type2);
			spdlog::debug("[Extractor] type2={} -> Final type: {}", static_cast<int>(type2),
			              creature.type == CreatureType::NPC       ? "NPC"
			              : creature.type == CreatureType::Monster ? "Monster"
			              : creature.type == CreatureType::Player  ? "Player"
			                                                       : "Unknown");
		}

		creature.speechBubble = msg.getU8();
		uint8_t markUnmarked = msg.getU8();
		uint8_t inspectionType = msg.getU8();
		creature.isUnpassable = msg.getBool();
		ttrace::protocol::otcr::readCreatureExtras(msg);

		spdlog::debug("[Extractor] Creature '{}': speechBubble={}, markUnmarked={}, inspectionType={}, isUnpassable={}",
		              creature.name, creature.speechBubble, markUnmarked, inspectionType, creature.isUnpassable);

		if (store) {
			m_creatures.addCreature(creatureId, creature);
			spdlog::debug("[Extractor] Stored creature: ID={}, Name='{}', Type={}, Pos=({},{},{})", creatureId, creature.name,
			              creature.type == CreatureType::NPC       ? "NPC"
			              : creature.type == CreatureType::Monster ? "Monster"
			              : creature.type == CreatureType::Player  ? "Player"
			                                                       : "Unknown",
			              creature.position.x, creature.position.y, creature.position.z);

			// CRITICO: Adiciona criatura ao tile para manter alinhamento de stackPos
			// O servidor inclui criaturas na contagem de posicao de pilha, entao nos tambem devemos
			// Isso evita desalinhamento de stackPos em TILE_REMOVE_THING e TILE_UPDATE_THING
			ObjectInstance creatureObj;
			creatureObj.id = static_cast<uint16_t>(creatureId & 0xFFFF);  // Usa os 16 bits inferiores do ID da criatura
			creatureObj.isCreature = true;
			creatureObj.data = 0;

			Field* field = m_worldMap.getOrCreateField(pos);
			if (!field->putObject(creatureObj)) {
				spdlog::warn("[Extractor] Tile at ({},{},{}) is full! Cannot add creature {} to maintain stackPos", pos.x,
				             pos.y, pos.z, creatureId);
			}
		}

	}
	// Ramo 2: CREATURE (referencia simples)
	else if (creatureType == CreatureInstanceType::CREATURE) {
		creatureId = msg.getU32();
		uint8_t direction = msg.getU8();
		bool canWalkthroughEx = msg.getBool();

		spdlog::debug("[Extractor] CREATURE: ID={}, direction={}, canWalkthrough={}", creatureId, direction,
		              canWalkthroughEx);

		// Atualizar posicao e estado de criatura existente
		Creature* existing = m_creatures.getCreature(creatureId);
		if (existing) {
			existing->position = pos;
			existing->direction = direction;
			existing->isUnpassable = !canWalkthroughEx;
		} else {
			spdlog::warn("[Extractor] CREATURE type referenced creature ID {} not found in storage", creatureId);
		}

		// Adiciona criatura ao tile para manter alinhamento de stackPos (mesmo que acima)
		if (store) {
			ObjectInstance creatureObj;
			creatureObj.id = static_cast<uint16_t>(creatureId & 0xFFFF);
			creatureObj.isCreature = true;
			creatureObj.data = 0;

			Field* field = m_worldMap.getOrCreateField(pos);
			if (!field->putObject(creatureObj)) {
				spdlog::warn("[Extractor] Tile at ({},{},{}) is full! Cannot add creature {} to maintain stackPos", pos.x,
				             pos.y, pos.z, creatureId);
			}
		}
	}
}

// [SYNC] getOutfit em ServerPackets
void Extractor::extractGetOutfit(NetworkMessage& msg, Outfit& outfit) {
	outfit.lookType = msg.getU16();

	if (outfit.lookType != 0) {
		outfit.lookHead = msg.getU8();
		outfit.lookBody = msg.getU8();
		outfit.lookLegs = msg.getU8();
		outfit.lookFeet = msg.getU8();
		outfit.lookAddons = msg.getU8();
	} else {
		outfit.lookTypeEx = msg.getU16();
	}
}

// [SYNC] getMount em ServerPackets
void Extractor::extractGetMount(NetworkMessage& msg, Outfit& outfit) {
	outfit.lookMount = msg.getU16();

	if (outfit.lookMount != 0) {
		outfit.lookMountHead = msg.getU8();
		outfit.lookMountBody = msg.getU8();
		outfit.lookMountLegs = msg.getU8();
		outfit.lookMountFeet = msg.getU8();
	}
}

// ============================================================================
// Novas funcoes de extracao completas retornando structs de dados completos
// [SYNC] com ServerPackets.hpp
// ============================================================================

// [SYNC] getOutfit em ServerPackets - retorna OutfitData
OutfitData Extractor::extractGetOutfitData(NetworkMessage& msg) {
	OutfitData outfit;
	outfit.lookType = msg.getU16();

	if (outfit.lookType != 0) {
		outfit.lookHead = msg.getU8();
		outfit.lookBody = msg.getU8();
		outfit.lookLegs = msg.getU8();
		outfit.lookFeet = msg.getU8();
		outfit.lookAddons = msg.getU8();
	} else {
		outfit.lookTypeEx = msg.getU16();
	}

	return outfit;
}

// [SYNC] getMount em ServerPackets - retorna MountData
MountData Extractor::extractGetMountData(NetworkMessage& msg, bool noSkipWithoutMount) {
	MountData mount;
	mount.lookMount = msg.getU16();

	if (mount.lookMount != 0 || noSkipWithoutMount) {
		mount.lookMountHead = msg.getU8();
		mount.lookMountBody = msg.getU8();
		mount.lookMountLegs = msg.getU8();
		mount.lookMountFeet = msg.getU8();
	}

	return mount;
}

// [SYNC] getCreatureIcon em ServerPackets - retorna CreatureIconData
CreatureIconData Extractor::extractGetCreatureIconData(NetworkMessage& msg) {
	CreatureIconData iconData;

	uint8_t count = msg.getU8();
	for (auto i = 0; i < count; ++i) {
		CreatureIconEntry entry;
		entry.icon = msg.getU8();
		entry.iconCategory = msg.getU8();
		entry.iconCount = msg.getU16();
		iconData.icons.push_back(entry);
	}

	return iconData;
}

// [SYNC] getItem em ServerPackets - retorna ItemData
ItemData Extractor::extractGetItemData(uint16_t itemId, NetworkMessage& msg) {
	ItemData itemData;

	// Se o ID ainda nao foi lido, ler do pacote
	if (itemId == 0) {
		itemId = msg.getU16();
	}
	itemData.itemId = itemId;

	// Items vazios ou invalidos
	if (itemId == EMPTY_ITEM_ID || itemId == INVALID_ITEM_ID) {
		itemData.isValid = false;
		return itemData;
	}

	auto& db = ItemDatabase::getInstance();

	if (!db.hasItem(itemId)) {
		spdlog::warn("[Extractor] extractGetItemData: Unknown itemId {} in ItemDatabase", itemId);
		itemData.isValid = false;
		itemData.existsInDatabase = false;
		return itemData;
	}

	itemData.existsInDatabase = true;
	const auto& item = db.getItemDatabase(itemId);

	// Items empilhaveis
	if (item.stackable) {
		itemData.count = msg.getU8();
	}

	// Containers de fluido/splash
	if (item.isFluidContainer || item.isSplash) {
		itemData.fluidType = msg.getU8();
	}

	// Items container
	if (item.isContainer) {
		itemData.isContainer = true;
		bool containerActived = true;

		if (OPENTIBIASERVER_TYPE == "CANARY") {
			const uint8_t peekContainerType = msg.peekU8();
			containerActived = false;
			if (peekContainerType == 0 || peekContainerType == 2 || peekContainerType == 4 || peekContainerType == 9 ||
			    peekContainerType == 11) {
				containerActived = true;
			}
		}

		if (containerActived) {
			itemData.containerData.containerType = msg.getU8();
			switch (itemData.containerData.containerType) {
			case 0:  // Normal
			case 4:  // Destaque de Loot
				break;
			case 1:  // LootContainer
				itemData.containerData.lootCategoryFlags = msg.getU32();
				break;
			case 2:  // Quiver
				itemData.containerData.quiverAmount = msg.getU32();
				break;
			case 3:  // ManagerUnknown
				itemData.containerData.managerLoot = msg.getU32();
				itemData.containerData.managerObtain = msg.getU32();
				break;
			case 8:  // Obtain
				itemData.containerData.obtainObtain = msg.getU32();
				break;
			case 9:  // Manager
				itemData.containerData.managerLoot = msg.getU32();
				itemData.containerData.managerObtain = msg.getU32();
				break;
			case 10:
				msg.getU32();  // unknown1
				msg.getU32();  // unknown2
				break;
			case 11:
				itemData.containerData.lootFlags = msg.getU32();
				itemData.containerData.ammoTotal = msg.getU32();
				itemData.containerData.obtainFlags = msg.getU32();
				break;
			default:
				spdlog::warn("[Extractor] extractGetItemData: Unknown containerType {} for item {}",
				             itemData.containerData.containerType, itemId);
				break;
			}
		}
	}

	// Items podium
	if (item.isPodium) {
		itemData.isPodium = true;
		itemData.podiumData.outfit = extractGetOutfitData(msg);
		itemData.podiumData.mount = extractGetMountData(msg);
		itemData.podiumData.lookDirection = msg.getU8();
		itemData.podiumData.podiumVisible = msg.getBool();
	}

	// Classificacao de upgrade (tier)
	if (item.upgradeClassification > 0) {
		itemData.tier = msg.getU8();
	}

	// Items com decaimento
	if (item.clockExpire || item.expire || item.expireStop) {
		itemData.decayTime = msg.getU32();
		itemData.isTimerBrandNew = msg.getBool();
	}

	// Items com desgaste
	if (item.wearOut) {
		itemData.charges = msg.getU32();
		itemData.isChargeBrandNew = msg.getBool();
	}

	// Items deco kit
	if (item.isDecoKit) {
		itemData.decoKitId = msg.getU16();
	}

	// OTCR: shader do item (feature 101)
	ttrace::protocol::otcr::readItemExtras(msg);

	itemData.isValid = true;
	return itemData;
}

// [SYNC] getCreature em ServerPackets - retorna CreatureData
CreatureData Extractor::extractGetCreatureData(uint16_t creatureType, NetworkMessage& msg) {
	CreatureData data;

	// Se o tipo ainda nao foi lido, ler do pacote
	if (creatureType == 0) {
		creatureType = msg.getU16();
	}
	data.instanceType = creatureType;

	if (creatureType == CreatureInstanceType::OUTDATED_CREATURE ||
	    creatureType == CreatureInstanceType::UNKNOWN_CREATURE) {
		if (creatureType == CreatureInstanceType::OUTDATED_CREATURE) {
			data.creatureId = msg.getU32();
		} else if (creatureType == CreatureInstanceType::UNKNOWN_CREATURE) {
			data.removeId = msg.getU32();
			data.creatureId = msg.getU32();
			data.creatureType = msg.getU8();

			if (data.creatureType == CreatureTypeEnums::CREATURETYPE_SUMMON_PLAYER) {
				data.masterId = msg.getU32();
			}

			data.name = msg.getString();
		}

		// Campos comuns para OUTDATED e UNKNOWN
		data.healthPercent = msg.getU8();
		data.direction = msg.getU8();

		// Outfit e Montaria
		data.outfit = extractGetOutfitData(msg);
		data.mount = extractGetMountData(msg);
		ttrace::protocol::otcr::readOutfitExtras(msg);

		// Informacao de luz
		data.lightLevel = msg.getU8();
		data.lightColor = msg.getU8();

		// Velocidade de passo
		data.stepSpeed = msg.getU16();

		// Icones da criatura
		data.icons = extractGetCreatureIconData(msg);

		// Indicadores de status
		data.skull = msg.getU8();
		data.partyShield = msg.getU8();

		if (creatureType != CreatureInstanceType::OUTDATED_CREATURE) {
			data.guildEmblem = msg.getU8();
		}

		// Tipo secundario de criatura
		data.creatureType2 = msg.getU8();
		if (data.creatureType2 == CreatureTypeEnums::CREATURETYPE_SUMMON_PLAYER) {
			data.masterId = msg.getU32();
		}

		// Vocacao para jogadores
		if (data.creatureType2 == CreatureTypeEnums::CREATURETYPE_PLAYER) {
			data.vocationClientId = msg.getU8();
		}

		// Elementos de UI
		data.speechBubble = msg.getU8();
		data.markUnmarked = msg.getU8();
		data.inspectionType = msg.getU8();
		data.canWalkthroughEx = msg.getBool();
		ttrace::protocol::otcr::readCreatureExtras(msg);

		data.isValid = true;

	} else if (creatureType == CreatureInstanceType::CREATURE) {
		// Atualizacao simples de criatura (apenas mudanca de direcao)
		data.creatureId = msg.getU32();
		data.direction = msg.getU8();
		data.canWalkthroughEx = msg.getBool();
		data.isValid = true;
	}

	return data;
}

// [SYNC] serverSendMapMoveNorth em ServerPackets
void Extractor::extractGetMapMoveNorth(NetworkMessage& msg) {
	--m_playerPosition.y;

	extractGetMapDescription(m_playerPosition.x - MAP_RANGE_LEFT, m_playerPosition.y - MAP_RANGE_TOP, m_playerPosition.z,
	                         MAP_WIDTH,
	                         1,  // Apenas 1 linha
	                         msg);
}

// [SYNC] serverSendMapMoveEast em ServerPackets
void Extractor::extractGetMapMoveEast(NetworkMessage& msg) {
	++m_playerPosition.x;

	extractGetMapDescription(m_playerPosition.x + MAP_RANGE_RIGHT, m_playerPosition.y - MAP_RANGE_TOP, m_playerPosition.z,
	                         1,  // Apenas 1 coluna
	                         MAP_HEIGHT, msg);
}

// [SYNC] serverSendMapMoveSouth em ServerPackets
void Extractor::extractGetMapMoveSouth(NetworkMessage& msg) {
	++m_playerPosition.y;

	extractGetMapDescription(m_playerPosition.x - MAP_RANGE_LEFT, m_playerPosition.y + MAP_RANGE_BOTTOM,
	                         m_playerPosition.z, MAP_WIDTH,
	                         1,  // Apenas 1 linha
	                         msg);
}

// [SYNC] serverSendMapMoveWest em ServerPackets
void Extractor::extractGetMapMoveWest(NetworkMessage& msg) {
	--m_playerPosition.x;

	extractGetMapDescription(m_playerPosition.x - MAP_RANGE_LEFT, m_playerPosition.y - MAP_RANGE_TOP, m_playerPosition.z,
	                         1,  // Apenas 1 coluna
	                         MAP_HEIGHT, msg);
}

// [SYNC] serverSendFloorChangeUp em ServerPackets
void Extractor::extractGetFloorChangeUp(NetworkMessage& msg) {
	--m_playerPosition.z;

	int skip = 0;

	if (m_playerPosition.z == MAP_INIT_SURFACE_LAYER) {
		// Chegou na superficie: carrega andares 7 ate 0
		for (int i = MAP_INIT_SURFACE_LAYER - MAP_LAYER_VIEW_LIMIT; i >= 0; --i) {
			skip = extractGetFloorDescription(msg, m_playerPosition.x - MAP_RANGE_LEFT, m_playerPosition.y - MAP_RANGE_TOP, i,
			                                  MAP_WIDTH, MAP_HEIGHT, MAP_INIT_SURFACE_LAYER - i, skip);
		}
	} else if (m_playerPosition.z > MAP_INIT_SURFACE_LAYER) {
		// Subindo no subterraneo: carrega 1 andar acima
		extractGetFloorDescription(msg, m_playerPosition.x - MAP_RANGE_LEFT, m_playerPosition.y - MAP_RANGE_TOP,
		                           m_playerPosition.z - MAP_LAYER_VIEW_LIMIT, MAP_WIDTH, MAP_HEIGHT, 3, skip);
	}

	// Ajuste de posicao (cliente move +1, +1)
	++m_playerPosition.x;
	++m_playerPosition.y;
}

// [SYNC] serverSendFloorChangeDown em ServerPackets
void Extractor::extractGetFloorChangeDown(NetworkMessage& msg) {
	++m_playerPosition.z;

	int skip = 0;

	if (m_playerPosition.z == MAP_LAYER_VIEW_LIMIT) {
		// Primeira camada subterranea: carrega multiplos andares
		int j, i;
		for (i = m_playerPosition.z, j = -1; i <= m_playerPosition.z + MAP_LAYER_VIEW_LIMIT; ++i, --j) {
			skip = extractGetFloorDescription(msg, m_playerPosition.x - MAP_RANGE_LEFT, m_playerPosition.y - MAP_RANGE_TOP, i,
			                                  MAP_WIDTH, MAP_HEIGHT, j, skip);
		}
	} else if (m_playerPosition.z > MAP_LAYER_VIEW_LIMIT && m_playerPosition.z < MAP_MAX_LAYERS) {
		// Descendo mais no subterraneo: carrega 1 andar abaixo
		extractGetFloorDescription(msg, m_playerPosition.x - MAP_RANGE_LEFT, m_playerPosition.y - MAP_RANGE_TOP,
		                           m_playerPosition.z + MAP_LAYER_VIEW_LIMIT, MAP_WIDTH, MAP_HEIGHT, -3, skip);
	}

	// Ajuste de posicao (cliente move -1, -1)
	--m_playerPosition.x;
	--m_playerPosition.y;
}

// [SYNC] serverSendTileAddThing em ServerPackets
void Extractor::extractGetTileAddThing(NetworkMessage& msg) {
	const Position pos = msg.getPosition();
	const uint8_t stackPos = msg.getU8();

	spdlog::debug("[Extractor] CREATE_ON_MAP at ({},{},{}), stack: {}", pos.x, pos.y, pos.z, stackPos);

	// CREATE_ON_MAP ADICIONA um novo objeto
	extractGetThing(msg, pos, true);
}

// [SYNC] serverSendTileUpdateThing em ServerPackets
void Extractor::extractGetTileUpdateThing(NetworkMessage& msg) {
	uint16_t x = msg.getU16();

	Position pos;
	uint8_t stackPos = 0;
	bool store = true;

	// Determina posicao: coordenadas absolutas ou de criatura conhecida
	if (x != 0xFFFF) {
		// Posicao absoluta
		pos.x = x;
		pos.y = msg.getU16();
		pos.z = msg.getU8();
		stackPos = msg.getU8();

		spdlog::debug("[Extractor] TILE_UPDATE pos: ({},{},{}), stack: {}", pos.x, pos.y, pos.z, stackPos);
	} else {
		// Posicao baseada em criatura conhecida
		const uint32_t creatureId = msg.getU32();

		spdlog::debug("[Extractor] TILE_UPDATE creature ID: {}", creatureId);

		Creature* creature = m_creatures.getCreature(creatureId);
		store = (creature != nullptr);
		pos = store ? creature->position : Position{};

		if (!store) {
			spdlog::warn("[Extractor] TILE_UPDATE references unknown creature {}", creatureId);
		}
	}

	// ╔════════════════════════════════════════════════════════╗
	// ║ CORRECAO CRITICA: TILE_UPDATE deve SUBSTITUIR, nao adicionar! ║
	// ╚════════════════════════════════════════════════════════╝
	//
	// O bug de duplicacao ocorria porque o codigo antigo apenas
	// chamava extractGetThing() que ADICIONA ao tile.
	//
	// TILE_UPDATE_THING (0x6B) deve:
	// 1. Ler o novo objeto do pacote
	// 2. SUBSTITUIR o objeto no stackPos especificado
	//
	// Nao podemos fazer isso durante o parsing porque o objeto
	// ainda nao foi lido. Solucao:
	// - Ler o objeto para um ObjectInstance temporario
	// - Substituir no tile usando replaceObject()

	if (!store) {
		// Se nao vamos armazenar, apenas parsear e descartar
		extractGetThing(msg, pos, false);
		return;
	}

	// Le o novo objeto
	const uint16_t newThingId = msg.getU16();

	// Verifica se e criatura (nao podemos substituir criaturas aqui)
	const bool isCreature = (newThingId == CreatureInstanceType::UNKNOWN_CREATURE ||
	                         newThingId == CreatureInstanceType::OUTDATED_CREATURE ||
	                         newThingId == CreatureInstanceType::CREATURE);

	if (isCreature) {
		// Criaturas sao gerenciadas separadamente, apenas parsear
		extractGetCreature(newThingId, msg, pos, true);
	} else {
		// E item: parsear e SUBSTITUIR
		ObjectInstance newObj = extractGetItem(newThingId, msg);

		Field* field = m_worldMap.getOrCreateField(pos);

		// SUBSTITUIR o objeto no stackPos (nao adicionar!)
		if (!field->replaceObject(stackPos, newObj)) {
			spdlog::warn("[Extractor] Could not replace object at ({},{},{}) stackPos {} (tile has {} objects)", pos.x, pos.y,
			             pos.z, stackPos, field->getObjectCount());

			// Alternativa: adicionar se nao conseguir substituir
			field->putObject(newObj);
		} else {
			spdlog::debug("[Extractor] Object {:#06x} replaced at ({},{},{}) stackPos {}", newObj.id, pos.x, pos.y, pos.z,
			              stackPos);
		}
	}
}

// [SYNC] serverSendTileRemoveThing em ServerPackets
void Extractor::extractGetTileRemoveThing(NetworkMessage& msg) {
	uint16_t x = msg.getU16();

	Position pos;
	uint8_t stackPos = 0;
	bool store = true;

	if (x != 0xFFFF) {
		pos.x = x;
		pos.y = msg.getU16();
		pos.z = msg.getU8();
		stackPos = msg.getU8();

		spdlog::debug("[Extractor] TILE_REMOVE pos: ({},{},{}), stack: {}", pos.x, pos.y, pos.z, stackPos);
	} else {
		const uint32_t creatureId = msg.getU32();

		spdlog::debug("[Extractor] TILE_REMOVE creature ID: {}", creatureId);

		Creature* creature = m_creatures.getCreature(creatureId);
		store = (creature != nullptr);
		pos = store ? creature->position : Position{};

		if (!store) {
			spdlog::warn("[Extractor] TILE_REMOVE references unknown creature {}", creatureId);
		}
	}

	// Remove objeto do tile
	if (store) {
		Field* field = m_worldMap.getField(pos);
		if (field && stackPos < field->getObjectCount()) {
			field->deleteObject(stackPos);
			spdlog::debug("[Extractor] Objeto removido de ({},{},{}) stackPos {}", pos.x, pos.y, pos.z, stackPos);
		} else {
			spdlog::warn("[Extractor] Tentativa de remover objeto de stackPos {} invalido.", stackPos);
		}
	}
}

// [SYNC] serverSendMoveCreature em ServerPackets
void Extractor::extractServerSendMoveCreature(NetworkMessage& msg) {
	const uint16_t x = msg.getU16();

	if (x != 0xFFFF) {
		// Movimento baseado em posicao
		Position oldPos{};
		oldPos.x = x;
		oldPos.y = msg.getU16();
		oldPos.z = msg.getU8();
		const uint8_t oldStackPos = msg.getU8();
		const Position newPos = msg.getPosition();

		spdlog::debug("[Extractor] MOVE_CREATURE: pos ({},{},{}) stackPos {} -> ({},{},{})", oldPos.x, oldPos.y, oldPos.z,
		              oldStackPos, newPos.x, newPos.y, newPos.z);

		// Busca criatura na posicao antiga
		auto allCreatures = m_creatures.getAllCreatures();
		for (auto* creature : allCreatures) {
			if (creature && creature->position == oldPos) {
				creature->position = newPos;
				spdlog::debug("[Extractor] Creature {} moved to ({},{},{})", creature->id, newPos.x, newPos.y, newPos.z);
				break;
			}
		}
	} else {
		// Movimento baseado em ID de criatura
		const uint32_t creatureId = msg.getU32();
		const Position newPos = msg.getPosition();

		spdlog::debug("[Extractor] MOVE_CREATURE: ID {} -> ({},{},{})", creatureId, newPos.x, newPos.y, newPos.z);

		Creature* creature = m_creatures.getCreature(creatureId);
		if (creature) {
			creature->position = newPos;
		} else {
			spdlog::warn("[Extractor] MOVE_CREATURE: creature {} not found", creatureId);
		}
	}
}

// [SYNC] serverSendKillTracker em ServerPackets - 0xD1
void Extractor::extractServerSendKillTracker(NetworkMessage& msg) {
	try {
		// Nome do monstro
		std::string monsterName = msg.getString();

		// Outfit usando extractGetOutfitData
		OutfitData outfit = extractGetOutfitData(msg);

		// Tamanho do corpo (numero de items de loot)
		uint8_t corpseSize = msg.getU8();

		// Parseia items de loot usando extractGetItemData
		std::vector<std::pair<uint16_t, uint8_t>> lootItems;

		for (auto i = 0; i < corpseSize; ++i) {
			ItemData itemData = extractGetItemData(0, msg);

			if (itemData.itemId != 0) {
				lootItems.emplace_back(itemData.itemId, itemData.count);
			}
		}

		spdlog::debug("[Extractor] KILL_TRACKER: monster='{}', lookType={}, lookTypeEx={}, loot items={}", monsterName,
		              outfit.lookType, outfit.lookTypeEx, corpseSize);

		// Registra loot no extrator de dados de monstros
		m_monsterDataExtractor.registerLoot(monsterName, outfit.lookType, outfit.lookTypeEx, lootItems);

	} catch (const std::exception& e) {
		spdlog::error("[Extractor] Error parsing KILL_TRACKER: {}", e.what());
	}
}

// [SYNC] serverSendTalk em ServerPackets - 0xAA
void Extractor::extractServerTalk(NetworkMessage& msg) {
	try {
		uint32_t statement = msg.getU32();
		std::string speakerName = msg.getString();

		bool isTraded = false;
		if (statement > 0) {
			isTraded = msg.getBool();
		}

		uint16_t speakerLevel = msg.getU16();
		uint8_t messageModeByte = msg.getU8();

		// Processa apenas falas de NPCs (TALKTYPE_SAY com level 0)
		// messageModeByte 1 = TALKTYPE_SAY
		if (messageModeByte == 1 && speakerLevel == 0) {
			Position pos = msg.getPosition();
			std::string text = msg.getString();

			// Registra como voz de NPC
			m_npcDataExtractor.registerVoice(speakerName, text);

			spdlog::debug("[Extractor] NPC_VOICE: '{}' at ({},{},{}) - '{}'", speakerName, pos.x, pos.y, pos.z,
			              text.substr(0, 50));
		}

	} catch (const std::exception& e) {
		spdlog::error("[Extractor] Error parsing SERVER_TALK: {}", e.what());
	}
}

// ============================================================================
// QUESTS
// ============================================================================

void Extractor::extractServerSendQuestList(NetworkMessage& msg) {
	try {
		uint16_t questCount = msg.getU16();

		for (uint16_t i = 0; i < questCount; ++i) {
			uint16_t questId = msg.getU16();
			std::string questName = msg.getString();
			bool completed = msg.getBool();

			m_questExtractor.registerQuestList(questId, questName, completed);
		}

		spdlog::debug("[Extractor] QUEST_LIST: {} quests registered", questCount);
	} catch (const std::exception& e) {
		spdlog::error("[Extractor] Error parsing SERVER_QUEST_LIST: {}", e.what());
	}
}

void Extractor::extractServerSendQuestLine(NetworkMessage& msg) {
	try {
		uint16_t questId = msg.getU16();
		uint8_t missionCount = msg.getU8();

		std::vector<QuestMission> missions;
		for (uint8_t i = 0; i < missionCount; ++i) {
			QuestMission mission;
			mission.missionId = msg.getU16();
			mission.name = msg.getString();
			mission.description = msg.getString();
			missions.push_back(std::move(mission));
		}

		m_questExtractor.registerQuestMissions(questId, missions);

		spdlog::debug("[Extractor] QUEST_LINE: questId={}, {} missions", questId, missionCount);
	} catch (const std::exception& e) {
		spdlog::error("[Extractor] Error parsing SERVER_QUEST_LINE: {}", e.what());
	}
}

void Extractor::extractServerSendQuestTracker(NetworkMessage& msg) {
	try {
		uint8_t unknown = msg.getU8();
		uint8_t remainingQuests = msg.getU8();
		uint8_t questCount = msg.getU8();
		(void)unknown;
		(void)remainingQuests;

		for (uint8_t i = 0; i < questCount; ++i) {
			uint16_t missionId = msg.getU16();
			uint16_t questId = msg.getU16();
			std::string questName = msg.getString();
			std::string missionName = msg.getString();
			std::string missionDesc = msg.getString();

			m_questExtractor.registerTrackedQuest(questId, questName, missionId, missionName, missionDesc);
		}

		spdlog::debug("[Extractor] QUEST_TRACKER: {} tracked quests", questCount);
	} catch (const std::exception& e) {
		spdlog::error("[Extractor] Error parsing SERVER_QUEST_TRACKER: {}", e.what());
	}
}

// ============================================================================
// PROCESSAMENTO DE PACOTES
// ============================================================================

void Extractor::processServerPacket(const std::vector<uint8_t>& data) {
	if (data.size() < 1) {
		return;
	}

	uint8_t opcode = 0;
	try {
		// Cria NetworkMessage para parsing usando versao do protocolo da gravacao
		NetworkMessage msg(m_protocolVersion, std::span<const uint8_t>(data));

		opcode = msg.getU8();
		m_opcodeCount[opcode]++;

		const size_t frameSize = data.size();

		// Verifica ItemDatabase na primeira execucao
		if (m_serverFrames == 0) {
			// Features OTCR sao por sessao: so valem depois do 0x43 desta gravacao
			ttrace::protocol::OTClientFeatureManager::getInstance().reset();

			auto& db = ItemDatabase::getInstance();
			if (!db.isLoaded()) {
				spdlog::error("[Extractor] ItemDatabase NOT LOADED!");
			} else {
				spdlog::info("[Extractor] ItemDatabase loaded: {} items", db.getItemCount());
			}

			spdlog::info("[Extractor] ========================================");
			spdlog::info("[Extractor] STARTING PACKET PROCESSING");
			spdlog::info("[Extractor] Each frame should contain EXACTLY ONE packet");
			spdlog::info("[Extractor] ========================================");
		}

		// Log periodico de progresso
		if (m_serverFrames % 5000 == 0 && m_serverFrames > 0) {
			spdlog::info("[Extractor] Processed {} server packets", m_serverFrames);
		}

		// ====================================================================
		// PROCESSAMENTO DE PACOTES POR OPCODE
		// ====================================================================
		// Nomenclatura sincronizada com ServerPackets.hpp
		// ====================================================================

		switch (static_cast<ServerOpcode>(opcode)) {
		// ============================================================
		// DESCRICAO COMPLETA DO MAPA (enviado no login)
		// ============================================================
		case ServerOpcode::SERVER_MAP_DESCRIPTION:
			spdlog::info("[Extractor] SERVER_MAP_DESCRIPTION (0x{:02X})", opcode);
			spdlog::info("[Extractor]   Frame size: {} bytes", frameSize);

			extractServerSendMapDescription(msg);

			// Verifica se o frame contem apenas um pacote
			if (msg.remaining() > 0) {
				spdlog::error("[Extractor] ERROR: {} bytes left after parsing! "
				              "Frame should contain EXACTLY one packet!",
				              msg.remaining());
				spdlog::error("[Extractor]   Next bytes: {:#06x}", msg.peekU16());
			} else {
				spdlog::info("[Extractor]   Frame parsed correctly (0 bytes remaining)");
			}
			break;

		// ============================================================
		// MOVIMENTO DO JOGADOR (envia novos tiles)
		// ============================================================
		case ServerOpcode::SERVER_MAP_MOVE_NORTH:
			extractGetMapMoveNorth(msg);
			if (msg.remaining() > 0) {
				spdlog::warn("[Extractor] MAP_MOVE_NORTH: {} bytes left unread", msg.remaining());
			}
			break;

		case ServerOpcode::SERVER_MAP_MOVE_SOUTH:
			extractGetMapMoveSouth(msg);
			if (msg.remaining() > 0) {
				spdlog::warn("[Extractor] MAP_MOVE_SOUTH: {} bytes left unread", msg.remaining());
			}
			break;

		case ServerOpcode::SERVER_MAP_MOVE_EAST:
			extractGetMapMoveEast(msg);
			if (msg.remaining() > 0) {
				spdlog::warn("[Extractor] MAP_MOVE_EAST: {} bytes left unread", msg.remaining());
			}
			break;

		case ServerOpcode::SERVER_MAP_MOVE_WEST:
			extractGetMapMoveWest(msg);
			if (msg.remaining() > 0) {
				spdlog::warn("[Extractor] MAP_MOVE_WEST: {} bytes left unread", msg.remaining());
			}
			break;

		// ============================================================
		// MUDANCA DE ANDAR (subir/descer escadas)
		// ============================================================
		case ServerOpcode::SERVER_FLOOR_CHANGE_UP:
			extractGetFloorChangeUp(msg);
			if (msg.remaining() > 0) {
				spdlog::warn("[Extractor] FLOOR_CHANGE_UP: {} bytes left unread", msg.remaining());
			}
			break;

		case ServerOpcode::SERVER_FLOOR_CHANGE_DOWN:
			extractGetFloorChangeDown(msg);
			if (msg.remaining() > 0) {
				spdlog::warn("[Extractor] FLOOR_CHANGE_DOWN: {} bytes left unread", msg.remaining());
			}
			break;

			// ============================================================
			// PACOTES DE ATUALIZACAO DE TILE
			// ============================================================
			// IMPORTANTE: Estes pacotes foram a fonte do bug de duplicacao!
			// A correcao esta em extractGetTileUpdateThing()
			// ============================================================

		case ServerOpcode::SERVER_TILE_ADD_THING:
			// ADICIONA um novo objeto no mapa
			extractGetTileAddThing(msg);
			if (msg.remaining() > 0) {
				spdlog::warn("[Extractor] CREATE_ON_MAP: {} bytes left unread", msg.remaining());
			}
			break;

		case ServerOpcode::SERVER_TILE_UPDATE_THING:
			// SUBSTITUI um objeto existente (FIX: agora usa replaceObject!)
			extractGetTileUpdateThing(msg);
			if (msg.remaining() > 0) {
				spdlog::warn("[Extractor] TILE_UPDATE_THING: {} bytes left unread", msg.remaining());
			}
			break;

		case ServerOpcode::SERVER_TILE_REMOVE_THING:
			// REMOVE um objeto do mapa
			extractGetTileRemoveThing(msg);
			if (msg.remaining() > 0) {
				spdlog::warn("[Extractor] TILE_REMOVE_THING: {} bytes left unread", msg.remaining());
			}
			break;

		case ServerOpcode::SERVER_MOVE_CREATURE:
			// Move uma criatura de uma posicao para outra
			extractServerSendMoveCreature(msg);
			if (msg.remaining() > 0) {
				spdlog::warn("[Extractor] MOVE_CREATURE: {} bytes left unread", msg.remaining());
			}
			break;

		// ============================================================
		// RASTREADOR DE KILLS (loot dos monstros mortos)
		// ============================================================
		case ServerOpcode::SERVER_KILL_TRACKER:
			extractServerSendKillTracker(msg);
			break;

		// ============================================================
		// FEATURES DO OTCLIENT (0x43): liga os campos extras OTCR
		// ============================================================
		case ServerOpcode::SERVER_FEATURES: {
			auto& features = ttrace::protocol::OTClientFeatureManager::getInstance();
			const uint16_t count = msg.getU16();
			for (uint16_t i = 0; i < count; ++i) {
				const auto feature = static_cast<ttrace::protocol::enums::OTClientFeature>(msg.getU8());
				if (msg.getU8() != 0) {
					features.enableFeature(feature);
				} else {
					features.disableFeature(feature);
				}
			}
			spdlog::info("[Extractor] SERVER_FEATURES: {} OTClient features ({} enabled)", count, features.getEnabledCount());
			break;
		}

		// ============================================================
		// FALA (falas de NPCs e criaturas)
		// ============================================================
		case ServerOpcode::SERVER_TALK:
			extractServerTalk(msg);
			break;

		// ============================================================
		// QUESTS (quest log, missoes e tracker)
		// ============================================================
		case ServerOpcode::SERVER_QUEST_LIST:
			extractServerSendQuestList(msg);
			break;

		case ServerOpcode::SERVER_QUEST_LINE:
			extractServerSendQuestLine(msg);
			break;

		case ServerOpcode::SERVER_QUEST_TRACKER:
			extractServerSendQuestTracker(msg);
			break;

		// ============================================================
		// OUTROS OPCODES (nao processados no momento)
		// ============================================================
		default:
			// Log apenas das primeiras ocorrencias para reduzir ruido
			if (m_opcodeCount[opcode] <= 3) {
				spdlog::debug("[Extractor] Unhandled opcode: 0x{:02X} ({})", opcode, static_cast<int>(opcode));
			}
			break;
		}

	} catch (const std::exception& e) {
		spdlog::error("[Extractor] ERROR parsing packet!");
		spdlog::error("[Extractor]   Opcode: 0x{:02X} ({})", opcode, static_cast<int>(opcode));
		spdlog::error("[Extractor]   Size: {} bytes", data.size());
		spdlog::error("[Extractor]   Error: {}", e.what());

		// Mostra preview dos dados para debug
		std::string hexPreview;
		const size_t previewSize = std::min(data.size(), size_t(32));
		for (size_t i = 0; i < previewSize; ++i) {
			char buf[8];
			snprintf(buf, sizeof(buf), "%02X ", data[i]);
			hexPreview += buf;
		}
		spdlog::error("[Extractor]   Data (first {} bytes): {}", previewSize, hexPreview);
	}
}

/**
 * @brief Processa pacotes enviados pelo cliente
 *
 * Atualmente nao processamos pacotes cliente->servidor, pois o extrator
 * foca em dados enviados PELO servidor (mapa, criaturas, items).
 *
 * Possiveis usos futuros:
 * - Rastrear movimento do jogador
 * - Registrar uso de items
 * - Registrar conversas com NPCs
 */
void Extractor::processClientPacket(const std::vector<uint8_t>& data) {
	// Cliente -> Servidor: nao processado no momento
	(void)data;  // Evita aviso de parametro nao usado
}

}  // namespace ttrace::extractor
