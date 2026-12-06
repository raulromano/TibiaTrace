#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "protocol/OTClientFeatureManager.hpp"
#include "protocol/parsers/NetworkMessage.hpp"

/**
 * @file OtcrExtras.hpp
 * @brief Campos extras do protocolo OTClient Redemption (OTCR)
 *
 * Servidores Canary que reconhecem um OTClient (sistema operacional OTCLIENT_*)
 * mandam o pacote SERVER_FEATURES (0x43) no login e passam a gravar campos a mais
 * em itens, criaturas e outfits (flag isOTCR do ProtocolGame). O client OTCR le
 * cada campo somente se a feature correspondente veio ligada no 0x43, e estas
 * funcoes espelham exatamente essa regra:
 *
 *   feature 101 GameItemShader              -> string shader no fim de cada item
 *   feature 102 GameCreatureShader          -> string shader no fim de cada criatura
 *   feature 103 GameCreatureAttachedEffect  -> u8 n + n*u16 no fim de cada criatura
 *   feature 118 GameWingsAurasEffectsShader -> u16 asa, u16 aura, u16 efeito, string
 *                                              shader depois de outfit+mount, e as
 *                                              listas extras da janela de outfit
 *
 * Sem o 0x43 (cliente oficial, servidor CipSoft) nenhuma feature fica ligada e
 * nada e lido, entao o parse do protocolo vanilla nao muda.
 *
 * Referencia: Canary ProtocolGame::AddItem / AddCreature / AddOutfitCustomOTCR /
 * sendOutfitWindowCustomOTCR e OTClient ProtocolGame::getItem / getCreature /
 * getOutfit / parseOpenOutfitWindow.
 */
namespace ttrace::protocol::otcr {

using enums::OTClientFeature;
using parsers::NetworkMessage;

inline bool enabled(OTClientFeature feature) {
	return OTClientFeatureManager::getInstance().isFeatureEnabled(feature);
}

struct OutfitExtras {
	uint16_t wings = 0;
	uint16_t aura = 0;
	uint16_t effect = 0;
	std::string shader;
};

struct CreatureExtras {
	std::string shader;
	std::vector<uint16_t> attachedEffects;
};

struct NamedEntry {
	uint16_t id = 0;
	std::string name;
};

struct OutfitWindowLists {
	std::vector<NamedEntry> wings;
	std::vector<NamedEntry> auras;
	std::vector<NamedEntry> effects;
	std::vector<NamedEntry> shaders;
};

/// Logo depois de outfit + mount (Canary AddOutfitCustomOTCR).
inline OutfitExtras readOutfitExtras(NetworkMessage& msg) {
	OutfitExtras extras;
	if (enabled(OTClientFeature::OTC_GameWingsAurasEffectsShader)) {
		extras.wings = msg.getU16();
		extras.aura = msg.getU16();
		extras.effect = msg.getU16();
		extras.shader = msg.getString();
	}
	return extras;
}

/// No fim de uma criatura completa (0x61/0x62), depois do byte de walkthrough.
inline CreatureExtras readCreatureExtras(NetworkMessage& msg) {
	CreatureExtras extras;
	if (enabled(OTClientFeature::OTC_GameCreatureShader)) {
		extras.shader = msg.getString();
	}
	if (enabled(OTClientFeature::OTC_GameCreatureAttachedEffect)) {
		const uint8_t count = msg.getU8();
		extras.attachedEffects.reserve(count);
		for (uint8_t i = 0; i < count; ++i) {
			extras.attachedEffects.push_back(msg.getU16());
		}
	}
	return extras;
}

/// No fim de cada item, depois de todos os campos dependentes de flags.
inline std::string readItemExtras(NetworkMessage& msg) {
	if (enabled(OTClientFeature::OTC_GameItemShader)) {
		return msg.getString();
	}
	return {};
}

/// No fim da janela de outfit (SERVER_CHOOSE_OUTFIT, tipo 0): asas, auras, efeitos, shaders.
inline OutfitWindowLists readOutfitWindowLists(NetworkMessage& msg) {
	OutfitWindowLists lists;
	if (!enabled(OTClientFeature::OTC_GameWingsAurasEffectsShader)) {
		return lists;
	}
	auto readList = [&msg](std::vector<NamedEntry>& out) {
		const uint8_t count = msg.getU8();
		out.reserve(count);
		for (uint8_t i = 0; i < count; ++i) {
			NamedEntry entry;
			entry.id = msg.getU16();
			entry.name = msg.getString();
			out.push_back(std::move(entry));
		}
	};
	readList(lists.wings);
	readList(lists.auras);
	readList(lists.effects);
	readList(lists.shaders);
	return lists;
}

}  // namespace ttrace::protocol::otcr
