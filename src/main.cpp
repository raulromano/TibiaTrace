#include "crypto/Rsa.hpp"
#include "crypto/Xtea.hpp"
#include "extractor/Extractor.hpp"
#include "extractor/assets/AssetDataProvider.hpp"
#include "extractor/proto/ProtoExtractor.hpp"
#include "network/proxy/HttpLoginProxy.hpp"
#include "network/proxy/ListenAddress.hpp"
#include "network/proxy/TcpProxy.hpp"
#include "network/store/GameEndpointStore.hpp"
#include "protocol/TrafficStats.hpp"
#include "protocol/items/AppearancesLoader.hpp"
#include "protocol/items/ItemDatabase.hpp"
#include "recorder/Recorder.hpp"
#include "utils/Common.hpp"
#include "utils/Constants.hpp"
#include "utils/StringUtils.hpp"
#include "web/PacketNotifier.hpp"
#include "web/ToolLogSink.hpp"
#include "web/TrackerData.hpp"
#include "web/WebServer.hpp"
#include "web/WebViewWindow.hpp"

// Cabecalhos Protobuf
#include <algorithm>
#include <array>
#include <charconv>
#include <csignal>
#include <iomanip>
#include <set>
#include <sstream>
#include <thread>

#include "appearances.pb.h"
#include "map.pb.h"
#include "sounds.pb.h"
#include "staticdata.pb.h"
#ifdef _WIN32
#include <shellapi.h>
#endif
#include <vector>

namespace {  // namespace anonimo (ligacao interna)

std::optional<std::string> readClientVersionFromPackage(const std::string& tibiaPackagesDir) {
	try {
		std::filesystem::path packageDir = std::filesystem::path(tibiaPackagesDir) / "package.json";
		std::ifstream in(packageDir, std::ios::binary);
		if (!in) {
			spdlog::error("[{}] Nao foi possivel abrir {}.", __FUNCTION__, packageDir.string());
			return std::nullopt;
		}

		std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
		if (data.empty()) {
			spdlog::error("[{}] package.json vazio em {}.", __FUNCTION__, packageDir.string());
			return std::nullopt;
		}

		auto packageJson = nlohmann::json::parse(data);
		if (packageJson.contains("version") && packageJson["version"].is_string()) {
			return packageJson["version"].get<std::string>();
		}

		spdlog::error("[{}] Campo 'version' nao encontrado em package.json.", __FUNCTION__);
		return std::nullopt;

	} catch (const std::exception& e) {
		spdlog::error("[{}] Erro ao ler package.json: {}.", __FUNCTION__, e.what());
		return std::nullopt;
	}
}

// Funcao generica para encontrar arquivo .dat pelo prefixo
std::optional<std::string> findAssetFile(const std::string& tibiaPackagesDir, const std::string& prefix) {
	try {
		std::filesystem::path assetsDir = std::filesystem::path(tibiaPackagesDir) / "assets";

		if (!std::filesystem::exists(assetsDir)) {
			return std::nullopt;
		}

		std::error_code ec;
		for (const auto& entry : std::filesystem::directory_iterator(assetsDir, ec)) {
			if (ec) {
				return std::nullopt;
			}

			if (entry.is_regular_file()) {
				std::string filename = entry.path().filename().string();
				if (filename.starts_with(prefix) && filename.ends_with(".dat")) {
					return entry.path().string();
				}
			}
		}

		return std::nullopt;

	} catch (const std::exception&) {
		return std::nullopt;
	}
}

std::optional<std::string> findAppearancesFile(const std::string& tibiaPackagesDir) {
	return findAssetFile(tibiaPackagesDir, "appearances-");
}

std::optional<std::string> findMapFile(const std::string& tibiaPackagesDir) {
	return findAssetFile(tibiaPackagesDir, "map-");
}

std::optional<std::string> findStaticDataFile(const std::string& tibiaPackagesDir) {
	return findAssetFile(tibiaPackagesDir, "staticdata-");
}

std::optional<std::string> findStaticMapDataFile(const std::string& tibiaPackagesDir) {
	return findAssetFile(tibiaPackagesDir, "staticmapdata-");
}

std::optional<std::string> findSoundsFile(const std::string& tibiaPackagesDir) {
	// Tentar localizacao mais recente primeiro (sounds/), depois voltar para localizacao antiga (client/sounds/).
	// std::array evita alocacao dinamica aqui sem alterar a ordem de busca nem o comportamento.
	try {
		const std::array searchPaths = {std::filesystem::path(tibiaPackagesDir) / "sounds",
		                                std::filesystem::path(tibiaPackagesDir) / "client" / "sounds"};

		for (const auto& soundsDir : searchPaths) {
			if (!std::filesystem::exists(soundsDir)) {
				continue;
			}

			std::error_code ec;
			for (const auto& entry : std::filesystem::directory_iterator(soundsDir, ec)) {
				if (ec) {
					continue;
				}

				if (entry.is_regular_file()) {
					std::string filename = entry.path().filename().string();
					if (filename.starts_with("sounds-") && filename.ends_with(".dat")) {
						return entry.path().string();
					}
				}
			}
		}

		return std::nullopt;

	} catch (const std::exception&) {
		return std::nullopt;
	}
}

// Auxiliar para escapar XML e remover caracteres de controle
std::string escapeXmlText(const std::string& text) {
	std::string escaped;
	escaped.reserve(text.size());
	for (unsigned char c : text) {
		// Filtrar caracteres de controle (exceto tabulacao, nova linha, retorno de carro)
		if (c < 0x20 && c != 0x09 && c != 0x0A && c != 0x0D) {
			continue;  // Ignorar caractere de controle
		}
		switch (c) {
		case '&':
			escaped += "&amp;";
			break;
		case '<':
			escaped += "&lt;";
			break;
		case '>':
			escaped += "&gt;";
			break;
		case '"':
			escaped += "&quot;";
			break;
		case '\'':
			escaped += "&apos;";
			break;
		default:
			escaped += c;
			break;
		}
	}
	return escaped;
}

// Exportar dados do map.proto para formato XML
bool exportMapToFile(const std::string& mapFilePath, const std::string& outputPath) {
	std::fstream fileStream(mapFilePath, std::ios::in | std::ios::binary);
	if (!fileStream.is_open()) {
		spdlog::error("Falha ao abrir arquivo map: {}", mapFilePath);
		return false;
	}

	tibia::protobuf::map::Map mapData;
	if (!mapData.ParseFromIstream(&fileStream)) {
		spdlog::error("Falha ao parsear arquivo map: {}", mapFilePath);
		return false;
	}
	fileStream.close();

	// Criar diretorio se nao existir
	std::filesystem::path filePath(outputPath);
	if (filePath.has_parent_path()) {
		std::error_code ec;
		std::filesystem::create_directories(filePath.parent_path(), ec);
	}

	std::ofstream outFile(outputPath);
	if (!outFile.is_open()) {
		spdlog::error("Falha ao criar arquivo de saida: {}", outputPath);
		return false;
	}

	outFile << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
	outFile << "<map>\n";

	// Metadados e dimensoes
	outFile << "\t<metadata>\n";
	outFile << "\t\t<total_areas>" << mapData.areas_size() << "</total_areas>\n";
	outFile << "\t\t<total_npcs>" << mapData.npcs_size() << "</total_npcs>\n";
	outFile << "\t\t<total_resource_files>" << mapData.resource_files_size() << "</total_resource_files>\n";

	// Dimensoes do mapa
	if (mapData.has_top_left_tile_coordinate() && mapData.has_bottom_right_tile_coordinate()) {
		const auto& topLeft = mapData.top_left_tile_coordinate();
		const auto& bottomRight = mapData.bottom_right_tile_coordinate();
		uint32_t width = bottomRight.x() - topLeft.x();
		uint32_t height = bottomRight.y() - topLeft.y();
		uint32_t floors = bottomRight.z() - topLeft.z() + 1;
		outFile << "\t\t<dimensions width=\"" << width << "\" height=\"" << height << "\" floors=\"" << floors << "\" />\n";
	}
	outFile << "\t</metadata>\n";

	// Coordenadas do mapa
	if (mapData.has_top_left_tile_coordinate()) {
		const auto& coord = mapData.top_left_tile_coordinate();
		outFile << "\t<top_left x=\"" << coord.x() << "\" y=\"" << coord.y() << "\" z=\"" << coord.z() << "\" />\n";
	}
	if (mapData.has_bottom_right_tile_coordinate()) {
		const auto& coord = mapData.bottom_right_tile_coordinate();
		outFile << "\t<bottom_right x=\"" << coord.x() << "\" y=\"" << coord.y() << "\" z=\"" << coord.z() << "\" />\n";
	}

	// Areas
	outFile << "\t<areas count=\"" << mapData.areas_size() << "\">\n";
	for (int i = 0; i < mapData.areas_size(); ++i) {
		const auto& area = mapData.areas(i);
		outFile << "\t\t<area";
		if (area.has_area_id())
			outFile << " id=\"" << area.area_id() << "\"";
		if (area.has_name())
			outFile << " name=\"" << escapeXmlText(area.name()) << "\"";
		if (area.has_alias() && !area.alias().empty())
			outFile << " alias=\"" << escapeXmlText(area.alias()) << "\"";

		// Adicionar tipo com nome legivel
		if (area.has_area_type()) {
			outFile << " type=\"" << area.area_type() << "\"";
			std::string typeName;
			switch (area.area_type()) {
			case tibia::protobuf::map::AREA_TYPE_AREA:
				typeName = "AREA";
				break;
			case tibia::protobuf::map::AREA_TYPE_SUBAREA:
				typeName = "SUBAREA";
				break;
			case tibia::protobuf::map::AREA_TYPE_NONE:
				typeName = "NONE";
				break;
			default:
				typeName = "UNKNOWN";
				break;
			}
			outFile << " type_name=\"" << typeName << "\"";
		}

		if (area.has_reject_donations())
			outFile << " reject_donations=\"" << (area.reject_donations() ? "true" : "false") << "\"";
		if (area.has_label_coordinate()) {
			const auto& coord = area.label_coordinate();
			outFile << " label_x=\"" << coord.x() << "\" label_y=\"" << coord.y() << "\" label_z=\"" << coord.z() << "\"";
		}

		// Adicionar contagem de subareas e os IDs
		if (area.subarea_ids_size() > 0) {
			outFile << " subarea_count=\"" << area.subarea_ids_size() << "\"";
			outFile << " subareas=\"";
			for (int j = 0; j < area.subarea_ids_size(); ++j) {
				if (j > 0)
					outFile << ",";
				outFile << area.subarea_ids(j);
			}
			outFile << "\"";
		} else {
			outFile << " subarea_count=\"0\"";
		}
		outFile << " />\n";
	}
	outFile << "\t</areas>\n";

	// NPCs
	outFile << "\t<npcs count=\"" << mapData.npcs_size() << "\">\n";
	for (int i = 0; i < mapData.npcs_size(); ++i) {
		const auto& npc = mapData.npcs(i);
		outFile << "\t\t<npc";
		if (npc.has_name())
			outFile << " name=\"" << escapeXmlText(npc.name()) << "\"";
		if (npc.has_subarea_id())
			outFile << " subarea_id=\"" << npc.subarea_id() << "\"";
		if (npc.has_tile_coordinate()) {
			const auto& coord = npc.tile_coordinate();
			outFile << " x=\"" << coord.x() << "\" y=\"" << coord.y() << "\" z=\"" << coord.z() << "\"";
		}
		outFile << " />\n";
	}
	outFile << "\t</npcs>\n";

	// Arquivos de recurso
	outFile << "\t<resource_files count=\"" << mapData.resource_files_size() << "\">\n";
	for (int i = 0; i < mapData.resource_files_size(); ++i) {
		const auto& file = mapData.resource_files(i);
		outFile << "\t\t<file";
		if (file.has_file_name())
			outFile << " name=\"" << escapeXmlText(file.file_name()) << "\"";

		// Adicionar tipo com nome legivel
		if (file.has_file_type()) {
			outFile << " type=\"" << file.file_type() << "\"";
			std::string typeName;
			switch (file.file_type()) {
			case tibia::protobuf::map::MAP_FILE_TYPE_SUBAREA:
				typeName = "SUBAREA";
				break;
			case tibia::protobuf::map::MAP_FILE_TYPE_SATELLITE:
				typeName = "SATELLITE";
				break;
			case tibia::protobuf::map::MAP_FILE_TYPE_MINIMAP:
				typeName = "MINIMAP";
				break;
			default:
				typeName = "UNKNOWN";
				break;
			}
			outFile << " type_name=\"" << typeName << "\"";
		}

		if (file.has_area_id())
			outFile << " area_id=\"" << file.area_id() << "\"";
		if (file.has_fields_width())
			outFile << " width=\"" << file.fields_width() << "\"";
		if (file.has_fields_height())
			outFile << " height=\"" << file.fields_height() << "\"";
		if (file.has_scale_factor())
			outFile << " scale=\"" << file.scale_factor() << "\"";
		if (file.has_top_left_coordinate()) {
			const auto& coord = file.top_left_coordinate();
			outFile << " x=\"" << coord.x() << "\" y=\"" << coord.y() << "\" z=\"" << coord.z() << "\"";
		}
		outFile << " />\n";
	}
	outFile << "\t</resource_files>\n";

	outFile << "</map>\n";
	outFile.close();

	// === Exportar formatos adicionais para Canary/OTServer ===

	// Extrair diretorio de saida do path original (reutiliza filePath ja definido)
	std::string outputDir = filePath.parent_path().string();
	if (outputDir.empty())
		outputDir = ".";

	// 1. Exportar NPCs em formato Canary (npcs.xml com posicoes para spawn)
	if (mapData.npcs_size() > 0) {
		std::string npcsPath = outputDir + "/npcs-spawn.xml";
		std::ofstream npcsFile(npcsPath);
		if (npcsFile.is_open()) {
			npcsFile << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
			npcsFile << "<!-- NPCs com posições para spawn - formato Canary/OTServer -->\n";
			npcsFile << "<!-- Copie estas entradas para seu arquivo world-npc.xml ou map-npc.xml -->\n";
			npcsFile << "<npcs>\n";

			for (int i = 0; i < mapData.npcs_size(); ++i) {
				const auto& npc = mapData.npcs(i);
				if (!npc.has_name() || !npc.has_tile_coordinate())
					continue;

				const auto& coord = npc.tile_coordinate();
				npcsFile << "\t<npc name=\"" << escapeXmlText(npc.name()) << "\"";
				npcsFile << " x=\"" << coord.x() << "\"";
				npcsFile << " y=\"" << coord.y() << "\"";
				npcsFile << " z=\"" << coord.z() << "\"";
				npcsFile << " spawntime=\"60\"";
				npcsFile << " direction=\"2\" />\n";
			}

			npcsFile << "</npcs>\n";
			npcsFile.close();
			spdlog::info("       -> npcs-spawn.xml (formato Canary spawn)");
		}
	}

	// 2. Exportar areas em formato detalhado para analise
	if (mapData.areas_size() > 0) {
		std::string areasPath = outputDir + "/areas-detailed.txt";
		std::ofstream areasFile(areasPath);
		if (areasFile.is_open()) {
			areasFile << "# Areas do mapa - Formato detalhado para análise\n";
			areasFile << "# Gerado por TibiaTrace\n";
			areasFile << "#\n";
			areasFile << "# Legenda:\n";
			areasFile << "#   AREA = Área principal (cidade, região)\n";
			areasFile << "#   SUBAREA = Subárea (parte de uma área maior)\n";
			areasFile << "#   reject_donations = true indica que a área não aceita doações\n";
			areasFile << "#\n\n";

			// Primeiro, criar um indice de areas
			areasFile << "========== RESUMO ==========\n";
			areasFile << "Total de áreas: " << mapData.areas_size() << "\n";

			// Contar por tipo
			int areaCount = 0, subareaCount = 0, noneCount = 0;
			for (int i = 0; i < mapData.areas_size(); ++i) {
				const auto& area = mapData.areas(i);
				if (area.has_area_type()) {
					switch (area.area_type()) {
					case tibia::protobuf::map::AREA_TYPE_AREA:
						areaCount++;
						break;
					case tibia::protobuf::map::AREA_TYPE_SUBAREA:
						subareaCount++;
						break;
					default:
						noneCount++;
						break;
					}
				}
			}
			areasFile << "  - Áreas principais: " << areaCount << "\n";
			areasFile << "  - Subáreas: " << subareaCount << "\n";
			areasFile << "  - Sem tipo: " << noneCount << "\n\n";

			// Listar areas principais com suas subareas
			areasFile << "========== ÁREAS PRINCIPAIS ==========\n\n";
			for (int i = 0; i < mapData.areas_size(); ++i) {
				const auto& area = mapData.areas(i);
				if (!area.has_area_type() || area.area_type() != tibia::protobuf::map::AREA_TYPE_AREA)
					continue;

				areasFile << "[" << (area.has_area_id() ? std::to_string(area.area_id()) : "?") << "] ";
				areasFile << (area.has_name() ? area.name() : "Unnamed");
				if (area.has_alias() && !area.alias().empty()) {
					areasFile << " (alias: " << area.alias() << ")";
				}
				areasFile << "\n";

				if (area.has_label_coordinate()) {
					const auto& coord = area.label_coordinate();
					areasFile << "    Label position: " << coord.x() << ", " << coord.y() << ", " << coord.z() << "\n";
				}

				if (area.has_reject_donations()) {
					areasFile << "    Reject donations: " << (area.reject_donations() ? "YES" : "no") << "\n";
				}

				if (area.subarea_ids_size() > 0) {
					areasFile << "    Subáreas (" << area.subarea_ids_size() << "): ";
					for (int j = 0; j < area.subarea_ids_size(); ++j) {
						if (j > 0)
							areasFile << ", ";
						areasFile << area.subarea_ids(j);
					}
					areasFile << "\n";
				}
				areasFile << "\n";
			}

			areasFile << "\n========== SUBÁREAS ==========\n\n";
			for (int i = 0; i < mapData.areas_size(); ++i) {
				const auto& area = mapData.areas(i);
				if (!area.has_area_type() || area.area_type() != tibia::protobuf::map::AREA_TYPE_SUBAREA)
					continue;

				areasFile << "[" << (area.has_area_id() ? std::to_string(area.area_id()) : "?") << "] ";
				areasFile << (area.has_name() ? area.name() : "Unnamed");
				if (area.has_alias() && !area.alias().empty()) {
					areasFile << " (alias: " << area.alias() << ")";
				}
				areasFile << "\n";
			}

			areasFile.close();
			spdlog::info("       -> areas-detailed.txt (análise de áreas)");
		}
	}

	// 3. Exportar arquivos de recurso em formato de lista (para referencia de minimaps/satellites)
	if (mapData.resource_files_size() > 0) {
		std::string resourcePath = outputDir + "/resource-files.txt";
		std::ofstream resourceFile(resourcePath);
		if (resourceFile.is_open()) {
			resourceFile << "# Resource Files do mapa (minimap, satellite, subarea)\n";
			resourceFile << "# Formato: TIPO | ARQUIVO | ÁREA_ID | DIMENSÕES | POSIÇÃO | ESCALA\n\n";

			// Contar por tipo
			int minimapCount = 0, satelliteCount = 0, subareaCount = 0;
			for (int i = 0; i < mapData.resource_files_size(); ++i) {
				const auto& file = mapData.resource_files(i);
				if (file.has_file_type()) {
					switch (file.file_type()) {
					case tibia::protobuf::map::MAP_FILE_TYPE_MINIMAP:
						minimapCount++;
						break;
					case tibia::protobuf::map::MAP_FILE_TYPE_SATELLITE:
						satelliteCount++;
						break;
					case tibia::protobuf::map::MAP_FILE_TYPE_SUBAREA:
						subareaCount++;
						break;
					}
				}
			}

			resourceFile << "Resumo:\n";
			resourceFile << "  - Minimaps: " << minimapCount << "\n";
			resourceFile << "  - Satellites: " << satelliteCount << "\n";
			resourceFile << "  - Subareas: " << subareaCount << "\n\n";

			resourceFile << "Detalhes:\n";
			for (int i = 0; i < mapData.resource_files_size(); ++i) {
				const auto& file = mapData.resource_files(i);
				std::string typeName = "UNKNOWN";
				if (file.has_file_type()) {
					switch (file.file_type()) {
					case tibia::protobuf::map::MAP_FILE_TYPE_MINIMAP:
						typeName = "MINIMAP";
						break;
					case tibia::protobuf::map::MAP_FILE_TYPE_SATELLITE:
						typeName = "SATELLITE";
						break;
					case tibia::protobuf::map::MAP_FILE_TYPE_SUBAREA:
						typeName = "SUBAREA";
						break;
					}
				}

				resourceFile << typeName << " | ";
				resourceFile << (file.has_file_name() ? file.file_name() : "unnamed") << " | ";
				resourceFile << "area_id=" << (file.has_area_id() ? std::to_string(file.area_id()) : "?") << " | ";
				resourceFile << (file.has_fields_width() ? std::to_string(file.fields_width()) : "?") << "x";
				resourceFile << (file.has_fields_height() ? std::to_string(file.fields_height()) : "?") << " | ";
				if (file.has_top_left_coordinate()) {
					const auto& coord = file.top_left_coordinate();
					resourceFile << coord.x() << "," << coord.y() << "," << coord.z();
				} else {
					resourceFile << "?,?,?";
				}
				resourceFile << " | scale=";
				if (file.has_scale_factor()) {
					resourceFile << file.scale_factor();
				} else {
					resourceFile << "1.0";
				}
				resourceFile << "\n";
			}

			resourceFile.close();
			spdlog::info("       -> resource-files.txt (lista de arquivos de recurso)");
		}
	}

	spdlog::info("Map exportado: {} areas, {} npcs, {} resource files", mapData.areas_size(), mapData.npcs_size(),
	             mapData.resource_files_size());
	return true;
}

// Converter enum ENumericSoundType para texto
std::string numericSoundTypeToString(tibia::protobuf::sound::ENumericSoundType type) {
	switch (type) {
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_UNKNOWN:
		return "Unknown";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_SPELL_ATTACK:
		return "SpellAttack";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_SPELL_HEALING:
		return "SpellHealing";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_SPELL_SUPPORT:
		return "SpellSupport";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_WEAPON_ATTACK:
		return "WeaponAttack";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_CREATURE_NOISE:
		return "CreatureNoise";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_CREATURE_DEATH:
		return "CreatureDeath";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_CREATURE_ATTACK:
		return "CreatureAttack";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_AMBIENCE_STREAM:
		return "AmbienceStream";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_FOOD_AND_DRINK:
		return "FoodAndDrink";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_ITEM_MOVEMENT:
		return "ItemMovement";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_EVENT:
		return "Event";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_UI:
		return "UI";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_WHISPER_WITHOUT_OPEN_CHAT:
		return "WhisperWithoutOpenChat";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_CHAT_MESSAGE:
		return "ChatMessage";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_PARTY:
		return "Party";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_VIP_LIST:
		return "VipList";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_RAID_ANNOUNCEMENT:
		return "RaidAnnouncement";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_SERVER_MESSAGE:
		return "ServerMessage";
	case tibia::protobuf::sound::NUMERIC_SOUND_TYPE_SPELL_GENERIC:
		return "SpellGeneric";
	default:
		return "Unknown";
	}
}

// Converter enum EMusicType para texto
std::string musicTypeToString(tibia::protobuf::sound::EMusicType type) {
	switch (type) {
	case tibia::protobuf::sound::MUSIC_TYPE_UNKNOWN:
		return "Unknown";
	case tibia::protobuf::sound::MUSIC_TYPE_MUSIC:
		return "Music";
	case tibia::protobuf::sound::MUSIC_TYPE_MUSIC_IMMEDIATE:
		return "MusicImmediate";
	case tibia::protobuf::sound::MUSIC_TYPE_MUSIC_TITLE:
		return "MusicTitle";
	default:
		return "Unknown";
	}
}

// Exportar dados do sounds.proto para formato XML
bool exportSoundsToFile(const std::string& soundsFilePath, const std::string& outputPath) {
	std::fstream fileStream(soundsFilePath, std::ios::in | std::ios::binary);
	if (!fileStream.is_open()) {
		spdlog::error("Falha ao abrir arquivo sounds: {}", soundsFilePath);
		return false;
	}

	tibia::protobuf::sound::Sounds soundsData;
	if (!soundsData.ParseFromIstream(&fileStream)) {
		spdlog::error("Falha ao parsear arquivo sounds: {}", soundsFilePath);
		return false;
	}
	fileStream.close();

	// Listar todos os arquivos de audio reais no diretorio client/sounds
	std::set<std::string> audioFiles;
	try {
		std::filesystem::path soundsDatPath(soundsFilePath);
		std::filesystem::path soundsDir = soundsDatPath.parent_path();

		std::error_code ec;
		for (const auto& entry : std::filesystem::directory_iterator(soundsDir, ec)) {
			if (!ec && entry.is_regular_file()) {
				std::string ext = entry.path().extension().string();
				// Formatos de audio comuns
				if (ext == ".ogg" || ext == ".wav" || ext == ".mp3") {
					audioFiles.insert(entry.path().filename().string());
				}
			}
		}
	} catch (...) {
		// Ignorar erros ao listar arquivos de audio
	}

	// Criar diretorio se nao existir
	std::filesystem::path filePath(outputPath);
	if (filePath.has_parent_path()) {
		std::error_code ec;
		std::filesystem::create_directories(filePath.parent_path(), ec);
	}

	std::ofstream outFile(outputPath);
	if (!outFile.is_open()) {
		spdlog::error("Falha ao criar arquivo de saida: {}", outputPath);
		return false;
	}

	outFile << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
	outFile << "<sounds>\n";

	// Sons
	outFile << "\t<sound_files count=\"" << soundsData.sound_size() << "\">\n";
	for (int i = 0; i < soundsData.sound_size(); ++i) {
		const auto& sound = soundsData.sound(i);
		outFile << "\t\t<sound";
		if (sound.has_id())
			outFile << " id=\"" << sound.id() << "\"";
		if (sound.has_filename())
			outFile << " filename=\"" << escapeXmlText(sound.filename()) << "\"";
		if (sound.has_original_filename())
			outFile << " original_filename=\"" << escapeXmlText(sound.original_filename()) << "\"";
		if (sound.has_is_stream())
			outFile << " is_stream=\"" << (sound.is_stream() ? "true" : "false") << "\"";
		outFile << " />\n";
	}
	outFile << "\t</sound_files>\n";

	// Efeitos sonoros numericos
	outFile << "\t<numeric_sound_effects count=\"" << soundsData.numeric_sound_effect_size() << "\">\n";
	for (int i = 0; i < soundsData.numeric_sound_effect_size(); ++i) {
		const auto& effect = soundsData.numeric_sound_effect(i);
		outFile << "\t\t<effect";
		if (effect.has_id())
			outFile << " id=\"" << effect.id() << "\"";
		if (effect.has_numeric_sound_type())
			outFile << " type=\"" << numericSoundTypeToString(effect.numeric_sound_type()) << "\"";
		if (effect.has_random_pitch()) {
			outFile << " pitch_min=\"" << effect.random_pitch().min() << "\" pitch_max=\"" << effect.random_pitch().max()
			        << "\"";
		}
		if (effect.has_random_volume()) {
			outFile << " volume_min=\"" << effect.random_volume().min() << "\" volume_max=\"" << effect.random_volume().max()
			        << "\"";
		}
		if (effect.has_simple_sound_effect()) {
			outFile << " sound_id=\"" << effect.simple_sound_effect().sound_id() << "\"";
		}
		if (effect.has_random_sound_effect() && effect.random_sound_effect().random_sound_id_size() > 0) {
			outFile << " random_sounds=\"";
			for (int j = 0; j < effect.random_sound_effect().random_sound_id_size(); ++j) {
				if (j > 0)
					outFile << ",";
				outFile << effect.random_sound_effect().random_sound_id(j);
			}
			outFile << "\"";
		}
		outFile << " />\n";
	}
	outFile << "\t</numeric_sound_effects>\n";

	// Streams de ambiencia
	outFile << "\t<ambience_streams count=\"" << soundsData.ambience_stream_size() << "\">\n";
	for (int i = 0; i < soundsData.ambience_stream_size(); ++i) {
		const auto& stream = soundsData.ambience_stream(i);
		outFile << "\t\t<stream";
		if (stream.has_id())
			outFile << " id=\"" << stream.id() << "\"";
		if (stream.has_looping_sound_id())
			outFile << " looping_sound_id=\"" << stream.looping_sound_id() << "\"";
		if (stream.delayed_effects_size() > 0) {
			outFile << ">\n";
			for (int j = 0; j < stream.delayed_effects_size(); ++j) {
				const auto& delayed = stream.delayed_effects(j);
				outFile << "\t\t\t<delayed_effect";
				if (delayed.has_numeric_sound_effect_id())
					outFile << " effect_id=\"" << delayed.numeric_sound_effect_id() << "\"";
				if (delayed.has_delay_seconds())
					outFile << " delay=\"" << delayed.delay_seconds() << "\"";
				outFile << " />\n";
			}
			outFile << "\t\t</stream>\n";
		} else {
			outFile << " />\n";
		}
	}
	outFile << "\t</ambience_streams>\n";

	// Streams de ambiencia de objetos
	outFile << "\t<ambience_object_streams count=\"" << soundsData.ambience_object_stream_size() << "\">\n";
	for (int i = 0; i < soundsData.ambience_object_stream_size(); ++i) {
		const auto& stream = soundsData.ambience_object_stream(i);
		outFile << "\t\t<object_stream";
		if (stream.has_id())
			outFile << " id=\"" << stream.id() << "\"";
		if (stream.has_max_sound_distance())
			outFile << " max_distance=\"" << stream.max_sound_distance() << "\"";
		if (stream.counted_appearance_types_size() > 0) {
			outFile << " appearance_types=\"";
			for (int j = 0; j < stream.counted_appearance_types_size(); ++j) {
				if (j > 0)
					outFile << ",";
				outFile << stream.counted_appearance_types(j);
			}
			outFile << "\"";
		}
		if (stream.sound_effects_size() > 0) {
			outFile << ">\n";
			for (int j = 0; j < stream.sound_effects_size(); ++j) {
				const auto& effect = stream.sound_effects(j);
				outFile << "\t\t\t<sound_effect";
				if (effect.has_count())
					outFile << " count=\"" << effect.count() << "\"";
				if (effect.has_looping_sound_id())
					outFile << " looping_sound_id=\"" << effect.looping_sound_id() << "\"";
				outFile << " />\n";
			}
			outFile << "\t\t</object_stream>\n";
		} else {
			outFile << " />\n";
		}
	}
	outFile << "\t</ambience_object_streams>\n";

	// Templates de musica
	outFile << "\t<music_templates count=\"" << soundsData.music_template_size() << "\">\n";
	for (int i = 0; i < soundsData.music_template_size(); ++i) {
		const auto& music = soundsData.music_template(i);
		outFile << "\t\t<music";
		if (music.has_id())
			outFile << " id=\"" << music.id() << "\"";
		if (music.has_sound_id())
			outFile << " sound_id=\"" << music.sound_id() << "\"";
		if (music.has_music_type())
			outFile << " type=\"" << musicTypeToString(music.music_type()) << "\"";
		outFile << " />\n";
	}
	outFile << "\t</music_templates>\n";

	outFile << "</sounds>\n";
	outFile.close();

	// === Exportar arquivo adicional com informacoes sobre sons de criaturas ===
	std::string outputDir = filePath.parent_path().string();
	if (outputDir.empty())
		outputDir = ".";

	// 1. Referencia de sons de criaturas (sons de vida + sons de morte)
	std::string creatureSoundsPath = outputDir + "/creature-sounds.txt";
	std::ofstream creatureSoundsFile(creatureSoundsPath);
	if (creatureSoundsFile.is_open()) {
		creatureSoundsFile << "# Creature Sounds Reference\n";
		creatureSoundsFile << "# Extraido do cliente Tibia por TibiaTrace\n";
		creatureSoundsFile << "#\n";
		creatureSoundsFile << "# Este arquivo lista todos os sons de criaturas disponiveis:\n";
		creatureSoundsFile << "#   - Bark sounds (sons que a criatura faz quando esta viva): IDs 2500-2544\n";
		creatureSoundsFile << "#   - Death sounds (sons de morte): IDs 2600-2644\n";
		creatureSoundsFile << "#\n\n";

		// Sons de criaturas (bark)
		creatureSoundsFile << "========== BARK SOUNDS (Creature Noises) ==========\n\n";
		creatureSoundsFile << "ID     | Category\n";
		creatureSoundsFile << "-------|--------------------------------------------------\n";
		creatureSoundsFile << "2500   | Amphibic (frogs, toads)\n";
		creatureSoundsFile << "2501   | Aquatic Beast\n";
		creatureSoundsFile << "2502   | Aquatic Critter\n";
		creatureSoundsFile << "2503   | Aquatic Deepling\n";
		creatureSoundsFile << "2504   | Aquatic Quara\n";
		creatureSoundsFile << "2505   | Bird\n";
		creatureSoundsFile << "2506   | Construct (golems, machines)\n";
		creatureSoundsFile << "2507   | Demon\n";
		creatureSoundsFile << "2508   | Dragon\n";
		creatureSoundsFile << "2509   | Elemental Earth\n";
		creatureSoundsFile << "2510   | Elemental Energy\n";
		creatureSoundsFile << "2511   | Elemental Fire\n";
		creatureSoundsFile << "2512   | Elemental Water\n";
		creatureSoundsFile << "2513   | Extra Dimensional Beast\n";
		creatureSoundsFile << "2514   | Extra Dimensional Energy\n";
		creatureSoundsFile << "2515   | Extra Dimensional Horror\n";
		creatureSoundsFile << "2516   | Fey (fairies, elves, pixies)\n";
		creatureSoundsFile << "2517   | Giant\n";
		creatureSoundsFile << "2518   | Human Female\n";
		creatureSoundsFile << "2519   | Human Male\n";
		creatureSoundsFile << "2520   | Humanoid Goblin\n";
		creatureSoundsFile << "2521   | Humanoid Orc\n";
		creatureSoundsFile << "2522   | Lycanthrope (werewolves, etc)\n";
		creatureSoundsFile << "2523   | Magical Energy\n";
		creatureSoundsFile << "2524   | Magical Horror\n";
		creatureSoundsFile << "2525   | Mammal Bear\n";
		creatureSoundsFile << "2526   | Mammal Critter\n";
		creatureSoundsFile << "2527   | Mammal Dog/Wolf\n";
		creatureSoundsFile << "2528   | Mammal Elephant\n";
		creatureSoundsFile << "2529   | Mammal Feral\n";
		creatureSoundsFile << "2530   | Mammal Horse\n";
		creatureSoundsFile << "2531   | Mammal Mammoth\n";
		creatureSoundsFile << "2532   | Monster (generic)\n";
		creatureSoundsFile << "2533   | Phantom (ghosts, spirits)\n";
		creatureSoundsFile << "2534   | Plant\n";
		creatureSoundsFile << "2535   | Reptile Large (lizards, crocodiles)\n";
		creatureSoundsFile << "2536   | Reptile Small (snakes)\n";
		creatureSoundsFile << "2537   | Slime\n";
		creatureSoundsFile << "2538   | Undead\n";
		creatureSoundsFile << "2539   | Vermin Critter\n";
		creatureSoundsFile << "2540   | Vermin Insect\n";
		creatureSoundsFile << "2541   | Vermin Rotworm\n";
		creatureSoundsFile << "2542   | Human Sage (wise old human)\n";
		creatureSoundsFile << "2543   | Human Crone (old witch)\n";
		creatureSoundsFile << "2544   | Ape\n\n";

		// Sons de morte
		creatureSoundsFile << "========== DEATH SOUNDS ==========\n\n";
		creatureSoundsFile << "ID     | Category\n";
		creatureSoundsFile << "-------|--------------------------------------------------\n";
		creatureSoundsFile << "2600   | Amphibic Death\n";
		creatureSoundsFile << "2601   | Aquatic Beast Death\n";
		creatureSoundsFile << "2602   | Aquatic Critter Death\n";
		creatureSoundsFile << "2603   | Aquatic Deepling Death\n";
		creatureSoundsFile << "2604   | Aquatic Quara Death\n";
		creatureSoundsFile << "2605   | Bird Death\n";
		creatureSoundsFile << "2606   | Construct Death\n";
		creatureSoundsFile << "2607   | Demon Death\n";
		creatureSoundsFile << "2608   | Dragon Death\n";
		creatureSoundsFile << "2609   | Elemental Earth Death\n";
		creatureSoundsFile << "2610   | Elemental Energy Death\n";
		creatureSoundsFile << "2611   | Elemental Fire Death\n";
		creatureSoundsFile << "2612   | Elemental Water Death\n";
		creatureSoundsFile << "2613   | Extra Dimensional Beast Death\n";
		creatureSoundsFile << "2614   | Extra Dimensional Energy Death\n";
		creatureSoundsFile << "2615   | Extra Dimensional Horror Death\n";
		creatureSoundsFile << "2616   | Fey Death\n";
		creatureSoundsFile << "2617   | Giant Death\n";
		creatureSoundsFile << "2618   | Human Female Death\n";
		creatureSoundsFile << "2619   | Human Male Death\n";
		creatureSoundsFile << "2620   | Humanoid Goblin Death\n";
		creatureSoundsFile << "2621   | Humanoid Orc Death\n";
		creatureSoundsFile << "2622   | Lycanthrope Death\n";
		creatureSoundsFile << "2623   | Magical Energy Death\n";
		creatureSoundsFile << "2624   | Magical Horror Death\n";
		creatureSoundsFile << "2625   | Mammal Bear Death\n";
		creatureSoundsFile << "2626   | Mammal Critter Death\n";
		creatureSoundsFile << "2627   | Mammal Dog/Wolf Death\n";
		creatureSoundsFile << "2628   | Mammal Elephant Death\n";
		creatureSoundsFile << "2629   | Mammal Feral Death\n";
		creatureSoundsFile << "2630   | Mammal Horse Death\n";
		creatureSoundsFile << "2631   | Mammal Mammoth Death\n";
		creatureSoundsFile << "2632   | Monster Death (generic)\n";
		creatureSoundsFile << "2633   | Phantom Death\n";
		creatureSoundsFile << "2634   | Plant Death\n";
		creatureSoundsFile << "2635   | Reptile Large Death\n";
		creatureSoundsFile << "2636   | Reptile Small Death\n";
		creatureSoundsFile << "2637   | Slime Death\n";
		creatureSoundsFile << "2638   | Undead Death\n";
		creatureSoundsFile << "2639   | Vermin Critter Death\n";
		creatureSoundsFile << "2640   | Vermin Insect Death\n";
		creatureSoundsFile << "2641   | Vermin Rotworm Death\n";
		creatureSoundsFile << "2642   | Human Sage Death\n";
		creatureSoundsFile << "2643   | Human Crone Death\n";
		creatureSoundsFile << "2644   | Ape Death\n\n";

		creatureSoundsFile.close();
		spdlog::info("       -> creature-sounds.txt (referencia de sons de criaturas)");
	}

	// 2. Lista de arquivos de audio
	if (!audioFiles.empty()) {
		std::string audioFilesPath = outputDir + "/audio-files-list.txt";
		std::ofstream audioFilesFile(audioFilesPath);
		if (audioFilesFile.is_open()) {
			audioFilesFile << "# Audio Files in client/sounds/\n";
			audioFilesFile << "# Total: " << audioFiles.size() << " files\n\n";
			for (const auto& file : audioFiles) {
				audioFilesFile << file << "\n";
			}
			audioFilesFile.close();
			spdlog::info("       -> audio-files-list.txt ({} arquivos de audio)", audioFiles.size());
		}
	}

	spdlog::info("Sounds exportado: {} sounds, {} effects, {} ambience streams, {} object streams, {} music templates",
	             soundsData.sound_size(), soundsData.numeric_sound_effect_size(), soundsData.ambience_stream_size(),
	             soundsData.ambience_object_stream_size(), soundsData.music_template_size());
	return true;
}

// Exportar dados do staticdata.proto para XML (casas, monstros, conquistas, bosses, quests)
bool exportStaticDataToFile(const std::string& staticDataFilePath, const std::string& outputDir) {
	std::fstream fileStream(staticDataFilePath, std::ios::in | std::ios::binary);
	if (!fileStream.is_open()) {
		spdlog::error("Falha ao abrir arquivo staticdata: {}", staticDataFilePath);
		return false;
	}

	tibia::protobuf::staticdata::StaticData staticData;
	if (!staticData.ParseFromIstream(&fileStream)) {
		spdlog::error("Falha ao parsear arquivo staticdata: {}", staticDataFilePath);
		return false;
	}
	fileStream.close();

	// Criar diretorio se nao existir
	std::error_code ec;
	std::filesystem::create_directories(outputDir, ec);

	bool success = false;

	// === Exportar Casas ===
	if (staticData.house_size() > 0) {
		std::string housesPath = outputDir + "/houses.xml";
		std::ofstream housesFile(housesPath);
		if (housesFile.is_open()) {
			housesFile << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
			housesFile << "<houses count=\"" << staticData.house_size() << "\">\n";

			for (int i = 0; i < staticData.house_size(); ++i) {
				const auto& house = staticData.house(i);
				housesFile << "\t<house";
				if (house.has_house_id())
					housesFile << " clientid=\"" << house.house_id() << "\"";
				if (house.has_name())
					housesFile << " name=\"" << escapeXmlText(house.name()) << "\"";
				if (house.has_unknownstring() && !house.unknownstring().empty()) {
					housesFile << " description=\"" << escapeXmlText(house.unknownstring()) << "\"";
				}
				if (house.has_price())
					housesFile << " rent=\"" << house.price() << "\"";
				if (house.has_beds())
					housesFile << " beds=\"" << house.beds() << "\"";
				if (house.has_size_sqm())
					housesFile << " size=\"" << house.size_sqm() << "\"";
				if (house.has_city())
					housesFile << " city=\"" << escapeXmlText(house.city()) << "\"";
				if (house.has_guildhall())
					housesFile << " guildhall=\"" << (house.guildhall() ? "true" : "false") << "\"";
				if (house.has_shop())
					housesFile << " shop=\"" << (house.shop() ? "true" : "false") << "\"";
				if (house.has_houseposition()) {
					const auto& pos = house.houseposition();
					if (pos.has_pos_x())
						housesFile << " posx=\"" << pos.pos_x() << "\"";
					if (pos.has_pos_y())
						housesFile << " posy=\"" << pos.pos_y() << "\"";
					if (pos.has_pos_z())
						housesFile << " posz=\"" << pos.pos_z() << "\"";
				}
				housesFile << " />\n";
			}

			housesFile << "</houses>\n";
			housesFile.close();
			spdlog::info("       -> houses.xml ({} casas)", staticData.house_size());
			success = true;
		}

		// Exportar em formato Canary/OTServer
		std::string canaryHousesPath = outputDir + "/houses-canary.xml";
		std::ofstream canaryHousesFile(canaryHousesPath);
		if (canaryHousesFile.is_open()) {
			canaryHousesFile << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
			canaryHousesFile << "<!-- Formato Canary/OTServer - Requer townid mapeado e entry x,y,z do mapa -->\n";
			canaryHousesFile << "<houses>\n";

			// Mapeamento de cidades para townid (baseado no nome da cidade)
			std::map<std::string, int> cityToTownId;
			int nextTownId = 1;

			for (int i = 0; i < staticData.house_size(); ++i) {
				const auto& house = staticData.house(i);
				std::string cityName = house.has_city() ? house.city() : "Unknown";
				if (cityToTownId.find(cityName) == cityToTownId.end()) {
					cityToTownId[cityName] = nextTownId++;
				}

				canaryHousesFile << "\t<house name=\"" << escapeXmlText(house.has_name() ? house.name() : "Unnamed House")
				                 << "\"";
				canaryHousesFile << " houseid=\"" << (house.has_house_id() ? house.house_id() : 0) << "\"";
				canaryHousesFile << " size=\"" << (house.has_size_sqm() ? house.size_sqm() : 0) << "\"";
				canaryHousesFile << " townid=\"" << cityToTownId[cityName] << "\"";
				canaryHousesFile << " rent=\"" << (house.has_price() ? house.price() : 0) << "\"";
				canaryHousesFile << " beds=\"" << (house.has_beds() ? house.beds() : 0) << "\"";
				canaryHousesFile << " guildhall=\"" << (house.has_guildhall() && house.guildhall() ? "1" : "0") << "\"";
				if (house.has_shop() && house.shop()) {
					canaryHousesFile << " shop=\"1\"";
				}
				// Posicao de entrada (a partir de housePosition se disponivel)
				if (house.has_houseposition()) {
					const auto& pos = house.houseposition();
					canaryHousesFile << " entryx=\"" << pos.pos_x() << "\"";
					canaryHousesFile << " entryy=\"" << pos.pos_y() << "\"";
					canaryHousesFile << " entryz=\"" << pos.pos_z() << "\"";
				}
				canaryHousesFile << " />\n";
			}

			canaryHousesFile << "</houses>\n";
			canaryHousesFile << "\n<!-- Town ID mapping:\n";
			for (const auto& [city, id] : cityToTownId) {
				canaryHousesFile << "     townid=" << id << " -> " << city << "\n";
			}
			canaryHousesFile << "-->\n";
			canaryHousesFile.close();
			spdlog::info("       -> houses-canary.xml (formato Canary/OTServer)");
		}
	}

	// === Exportar Monstros ===
	if (staticData.monster_size() > 0) {
		std::string monstersPath = outputDir + "/monsters-staticdata.xml";
		std::ofstream monstersFile(monstersPath);
		if (monstersFile.is_open()) {
			monstersFile << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
			monstersFile << "<monsters count=\"" << staticData.monster_size() << "\">\n";

			for (int i = 0; i < staticData.monster_size(); ++i) {
				const auto& monster = staticData.monster(i);
				monstersFile << "\t<monster";
				if (monster.has_raceid())
					monstersFile << " raceid=\"" << monster.raceid() << "\"";
				if (monster.has_name())
					monstersFile << " name=\"" << escapeXmlText(monster.name()) << "\"";
				if (monster.has_appearance_type()) {
					const auto& app = monster.appearance_type();
					if (app.has_outfittype())
						monstersFile << " looktype=\"" << app.outfittype() << "\"";
					if (app.has_outfitaddon())
						monstersFile << " lookaddon=\"" << app.outfitaddon() << "\"";
					if (app.has_itemtype())
						monstersFile << " lookitem=\"" << app.itemtype() << "\"";
					if (app.has_colors()) {
						const auto& colors = app.colors();
						if (colors.has_lookhead())
							monstersFile << " lookhead=\"" << colors.lookhead() << "\"";
						if (colors.has_lookbody())
							monstersFile << " lookbody=\"" << colors.lookbody() << "\"";
						if (colors.has_looklegs())
							monstersFile << " looklegs=\"" << colors.looklegs() << "\"";
						if (colors.has_lookfeet())
							monstersFile << " lookfeet=\"" << colors.lookfeet() << "\"";
					}
				}
				monstersFile << " />\n";
			}

			monstersFile << "</monsters>\n";
			monstersFile.close();
			spdlog::info("       -> monsters-staticdata.xml ({} monstros)", staticData.monster_size());
			success = true;
		}
	}

	// === Exportar Bosses ===
	if (staticData.boss_size() > 0) {
		std::string bossesPath = outputDir + "/bosses.xml";
		std::ofstream bossesFile(bossesPath);
		if (bossesFile.is_open()) {
			bossesFile << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
			bossesFile << "<bosses count=\"" << staticData.boss_size() << "\">\n";

			for (int i = 0; i < staticData.boss_size(); ++i) {
				const auto& boss = staticData.boss(i);
				bossesFile << "\t<boss";
				if (boss.has_id())
					bossesFile << " id=\"" << boss.id() << "\"";
				if (boss.has_name())
					bossesFile << " name=\"" << escapeXmlText(boss.name()) << "\"";
				if (boss.has_appearance_type()) {
					const auto& app = boss.appearance_type();
					if (app.has_outfittype())
						bossesFile << " looktype=\"" << app.outfittype() << "\"";
					if (app.has_outfitaddon())
						bossesFile << " lookaddon=\"" << app.outfitaddon() << "\"";
					if (app.has_itemtype())
						bossesFile << " lookitem=\"" << app.itemtype() << "\"";
					if (app.has_colors()) {
						const auto& colors = app.colors();
						if (colors.has_lookhead())
							bossesFile << " lookhead=\"" << colors.lookhead() << "\"";
						if (colors.has_lookbody())
							bossesFile << " lookbody=\"" << colors.lookbody() << "\"";
						if (colors.has_looklegs())
							bossesFile << " looklegs=\"" << colors.looklegs() << "\"";
						if (colors.has_lookfeet())
							bossesFile << " lookfeet=\"" << colors.lookfeet() << "\"";
					}
				}
				bossesFile << " />\n";
			}

			bossesFile << "</bosses>\n";
			bossesFile.close();
			spdlog::info("       -> bosses.xml ({} bosses)", staticData.boss_size());
			success = true;
		}
	}

	// === Exportar Conquistas ===
	if (staticData.achievements_size() > 0) {
		std::string achievementsPath = outputDir + "/achievements.xml";
		std::ofstream achievementsFile(achievementsPath);
		if (achievementsFile.is_open()) {
			achievementsFile << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
			achievementsFile << "<achievements count=\"" << staticData.achievements_size() << "\">\n";

			for (int i = 0; i < staticData.achievements_size(); ++i) {
				const auto& achievement = staticData.achievements(i);
				achievementsFile << "\t<achievement";
				if (achievement.has_achievement_id())
					achievementsFile << " id=\"" << achievement.achievement_id() << "\"";
				if (achievement.has_name())
					achievementsFile << " name=\"" << escapeXmlText(achievement.name()) << "\"";
				if (achievement.has_grade())
					achievementsFile << " grade=\"" << achievement.grade() << "\"";
				if (achievement.has_description()) {
					achievementsFile << " description=\"" << escapeXmlText(achievement.description()) << "\"";
				}
				achievementsFile << " />\n";
			}

			achievementsFile << "</achievements>\n";
			achievementsFile.close();
			spdlog::info("       -> achievements.xml ({} conquistas)", staticData.achievements_size());
			success = true;
		}
	}

	// === Exportar Quests ===
	if (staticData.quest_size() > 0) {
		std::string questsPath = outputDir + "/quests.xml";
		std::ofstream questsFile(questsPath);
		if (questsFile.is_open()) {
			questsFile << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
			questsFile << "<quests count=\"" << staticData.quest_size() << "\">\n";

			for (int i = 0; i < staticData.quest_size(); ++i) {
				const auto& quest = staticData.quest(i);
				questsFile << "\t<quest";
				if (quest.has_id())
					questsFile << " id=\"" << quest.id() << "\"";
				if (quest.has_name())
					questsFile << " name=\"" << escapeXmlText(quest.name()) << "\"";
				questsFile << " />\n";
			}

			questsFile << "</quests>\n";
			questsFile.close();
			spdlog::info("       -> quests.xml ({} quests)", staticData.quest_size());
			success = true;
		}
	}

	return success;
}

// Exportar lista de efeitos magicos com IDs e nomes
bool exportEffectsListToFile(const std::string& outputPath) {
	const auto& appearancesLoader = ttrace::protocol::items::AppearancesLoader::getInstance();

	if (!appearancesLoader.isLoaded()) {
		spdlog::error("Appearances nao foram carregadas");
		return false;
	}

	const auto* appearances = appearancesLoader.getAppearances();
	if (!appearances) {
		return false;
	}

	std::ofstream outFile(outputPath);
	if (!outFile.is_open()) {
		spdlog::error("Falha ao criar arquivo: {}", outputPath);
		return false;
	}

	outFile << "# Effects List (Magic Effects)\n";
	outFile << "# Extraido do cliente Tibia por TibiaTrace\n";
	outFile << "#\n";
	outFile << "# Total: " << appearancesLoader.getEffectCount() << " effects\n";
	outFile << "# Max ID: " << appearancesLoader.getMaxEffectId() << "\n";
	outFile << "#\n";
	outFile << "# Format: ID | Name (if available)\n";
	outFile << "#\n\n";

	// Coletar todos os efeitos e ordenar por ID
	std::vector<std::pair<uint32_t, std::string>> effectsList;
	for (int i = 0; i < appearances->effect_size(); ++i) {
		const auto& effect = appearances->effect(i);
		if (effect.has_id()) {
			std::string name = effect.has_name() ? effect.name() : "";
			effectsList.push_back(std::make_pair(effect.id(), name));
		}
	}

	// Ordenar por ID
	std::sort(effectsList.begin(), effectsList.end(), [](const auto& a, const auto& b) { return a.first < b.first; });

	outFile << "ID     | Name\n";
	outFile << "-------|--------------------------------------------------\n";
	for (const auto& effect : effectsList) {
		outFile << std::setw(6) << effect.first << " | ";
		if (!effect.second.empty()) {
			outFile << effect.second;
		} else {
			outFile << "(unnamed)";
		}
		outFile << "\n";
	}

	outFile.close();
	return true;
}

// Exportar lista de projeteis (efeitos de distancia) com IDs e nomes
bool exportMissilesListToFile(const std::string& outputPath) {
	const auto& appearancesLoader = ttrace::protocol::items::AppearancesLoader::getInstance();

	if (!appearancesLoader.isLoaded()) {
		spdlog::error("Appearances nao foram carregadas");
		return false;
	}

	const auto* appearances = appearancesLoader.getAppearances();
	if (!appearances) {
		return false;
	}

	std::ofstream outFile(outputPath);
	if (!outFile.is_open()) {
		spdlog::error("Falha ao criar arquivo: {}", outputPath);
		return false;
	}

	outFile << "# Missiles List (Distance Effects / Projectiles)\n";
	outFile << "# Extraido do cliente Tibia por TibiaTrace\n";
	outFile << "#\n";
	outFile << "# Total: " << appearancesLoader.getMissileCount() << " missiles\n";
	outFile << "# Max ID: " << appearancesLoader.getMaxMissileId() << "\n";
	outFile << "#\n";
	outFile << "# Format: ID | Name (if available)\n";
	outFile << "#\n\n";

	// Coletar todos os projeteis e ordenar por ID
	std::vector<std::pair<uint32_t, std::string>> missilesList;
	for (int i = 0; i < appearances->missile_size(); ++i) {
		const auto& missile = appearances->missile(i);
		if (missile.has_id()) {
			std::string name = missile.has_name() ? missile.name() : "";
			missilesList.push_back(std::make_pair(missile.id(), name));
		}
	}

	// Ordenar por ID
	std::sort(missilesList.begin(), missilesList.end(), [](const auto& a, const auto& b) { return a.first < b.first; });

	outFile << "ID     | Name\n";
	outFile << "-------|--------------------------------------------------\n";
	for (const auto& missile : missilesList) {
		outFile << std::setw(6) << missile.first << " | ";
		if (!missile.second.empty()) {
			outFile << missile.second;
		} else {
			outFile << "(unnamed)";
		}
		outFile << "\n";
	}

	outFile.close();
	return true;
}

// Exportar lista de outfits com IDs e nomes
bool exportOutfitsListToFile(const std::string& outputPath) {
	const auto& appearancesLoader = ttrace::protocol::items::AppearancesLoader::getInstance();

	if (!appearancesLoader.isLoaded()) {
		spdlog::error("Appearances nao foram carregadas");
		return false;
	}

	const auto* appearances = appearancesLoader.getAppearances();
	if (!appearances) {
		return false;
	}

	std::ofstream outFile(outputPath);
	if (!outFile.is_open()) {
		spdlog::error("Falha ao criar arquivo: {}", outputPath);
		return false;
	}

	outFile << "# Outfits List\n";
	outFile << "# Extraido do cliente Tibia por TibiaTrace\n";
	outFile << "#\n";
	outFile << "# Total: " << appearancesLoader.getOutfitCount() << " outfits\n";
	outFile << "#\n";
	outFile << "# Format: ID | Name | Type\n";
	outFile << "#\n\n";

	// Coletar todos os outfits e ordenar por ID
	std::vector<std::tuple<uint32_t, std::string, std::string>> outfitsList;
	for (int i = 0; i < appearances->outfit_size(); ++i) {
		const auto& outfit = appearances->outfit(i);
		if (outfit.has_id()) {
			std::string name = outfit.has_name() ? outfit.name() : "";

			// Determinar tipo do outfit baseado nas flags
			std::string type = "outfit";
			if (outfit.has_flags()) {
				const auto& flags = outfit.flags();
				// Verificar se eh um cadaver
				if (flags.corpse()) {
					type = "corpse";
				}
				// Montarias geralmente tem IDs mais altos (>= 500 na maioria das versoes)
				else if (outfit.id() >= 500) {
					type = "mount";
				}
			}

			outfitsList.push_back(std::make_tuple(outfit.id(), name, type));
		}
	}

	// Ordenar por ID
	std::sort(outfitsList.begin(), outfitsList.end(),
	          [](const auto& a, const auto& b) { return std::get<0>(a) < std::get<0>(b); });

	outFile << "ID     | Name                                      | Type\n";
	outFile << "-------|-------------------------------------------|----------\n";
	for (const auto& outfit : outfitsList) {
		outFile << std::setw(6) << std::get<0>(outfit) << " | ";
		outFile << std::setw(41) << std::left;
		if (!std::get<1>(outfit).empty()) {
			outFile << std::get<1>(outfit);
		} else {
			outFile << "(unnamed)";
		}
		outFile << " | " << std::get<2>(outfit) << "\n";
	}

	outFile.close();
	return true;
}

// Exportar lista resumida de objects (items) - mais leve que items-appearances.xml
bool exportObjectsListToFile(const std::string& outputPath) {
	const auto& appearancesLoader = ttrace::protocol::items::AppearancesLoader::getInstance();

	if (!appearancesLoader.isLoaded()) {
		spdlog::error("Appearances nao foram carregadas");
		return false;
	}

	const auto* appearances = appearancesLoader.getAppearances();
	if (!appearances) {
		return false;
	}

	std::ofstream outFile(outputPath);
	if (!outFile.is_open()) {
		spdlog::error("Falha ao criar arquivo: {}", outputPath);
		return false;
	}

	outFile << "# Objects List (Items)\n";
	outFile << "# Extraido do cliente Tibia por TibiaTrace\n";
	outFile << "#\n";
	outFile << "# Total: " << appearancesLoader.getObjectCount() << " objects\n";
	outFile << "#\n";
	outFile << "# Format: ID | Name | Type/Category\n";
	outFile << "#\n\n";

	// Coletar todos os objetos e ordenar por ID
	std::vector<std::tuple<uint32_t, std::string, std::string>> objectsList;
	for (int i = 0; i < appearances->object_size(); ++i) {
		const auto& object = appearances->object(i);
		if (object.has_id()) {
			std::string name = object.has_name() ? object.name() : "";

			// Determinar categoria/tipo baseado nas flags
			std::string category = "item";
			if (object.has_flags()) {
				const auto& flags = object.flags();
				if (flags.container()) {
					category = "container";
				} else if (flags.has_market()) {
					// Usar categoria do mercado se disponivel
					const auto& market = flags.market();
					if (market.has_category()) {
						switch (market.category()) {
						case 1:
							category = "armor";
							break;
						case 2:
							category = "amulet/necklace";
							break;
						case 3:
							category = "boots";
							break;
						case 4:
							category = "container";
							break;
						case 5:
							category = "decoration";
							break;
						case 6:
							category = "food";
							break;
						case 7:
							category = "helmet";
							break;
						case 8:
							category = "legs";
							break;
						case 9:
							category = "other";
							break;
						case 10:
							category = "potion";
							break;
						case 11:
							category = "ring";
							break;
						case 12:
							category = "rune";
							break;
						case 13:
							category = "shield";
							break;
						case 14:
							category = "tool";
							break;
						case 15:
							category = "valuable";
							break;
						case 16:
							category = "ammunition";
							break;
						case 17:
							category = "axe";
							break;
						case 18:
							category = "club";
							break;
						case 19:
							category = "distance";
							break;
						case 20:
							category = "sword";
							break;
						case 21:
							category = "wand/rod";
							break;
						case 22:
							category = "premium scroll";
							break;
						case 23:
							category = "gold pouch";
							break;
						default:
							category = "market item";
							break;
						}
					}
				} else if (flags.has_write()) {
					category = "writable";
				} else if (flags.liquidcontainer() || flags.liquidpool()) {
					category = "liquid";
				} else if (flags.corpse()) {
					category = "corpse";
				}
			}

			objectsList.push_back(std::make_tuple(object.id(), name, category));
		}
	}

	// Ordenar por ID
	std::sort(objectsList.begin(), objectsList.end(),
	          [](const auto& a, const auto& b) { return std::get<0>(a) < std::get<0>(b); });

	outFile << "ID     | Name                                      | Category\n";
	outFile << "-------|-------------------------------------------|------------------\n";
	for (const auto& object : objectsList) {
		outFile << std::setw(6) << std::get<0>(object) << " | ";
		outFile << std::setw(41) << std::left;
		if (!std::get<1>(object).empty()) {
			outFile << std::get<1>(object);
		} else {
			outFile << "(unnamed)";
		}
		outFile << " | " << std::get<2>(object) << "\n";
	}

	outFile.close();
	return true;
}

// ============================================================================
// Estado persistente do sniffer (criado quando o usuario clica Iniciar na GUI)
// ============================================================================

struct SnifferState {
	std::unique_ptr<GameEndpointStore> endpointStore;
	std::unique_ptr<TcpProxy> gameProxy;
	std::unique_ptr<ttrace::recorder::SessionRecorder> recorder;
	std::unique_ptr<HttpLoginProxy> loginProxy;
	std::string clientVersion;
};

std::unique_ptr<SnifferState> g_sniffer;

/// Iniciar o sniffer a partir da GUI (chamado via /api/start POST).
/// Retorna string vazia em caso de sucesso, ou mensagem de erro em caso de falha.
std::string startSnifferFromGUI(asio::io_context& io, ttrace::web::WebServer& webServer, const std::string& loginUrl,
                                const std::string& tibiaDir, int rsaKeyType = 0,
                                const std::string& rsaCustomModulus = "", std::string rsaPrivateKeyPath = "",
                                std::string xteaDeltaHex = "", bool loginListenAll = false) {
	// 00) Delta do XTEA: padrao do Tibia, ou o de um servidor com XTEA proprio (painel ou TIBIATRACE_XTEA_DELTA)
	if (xteaDeltaHex.empty()) {
		if (const char* envDelta = std::getenv("TIBIATRACE_XTEA_DELTA")) {
			xteaDeltaHex = envDelta;
		}
	}
	uint32_t xteaDeltaValue = ttrace::crypto::XTEA_DEFAULT_DELTA;
	if (!xteaDeltaHex.empty()) {
		try {
			size_t parsed = 0;
			const unsigned long value = std::stoul(xteaDeltaHex, &parsed, 16);
			if (parsed != xteaDeltaHex.size() || value == 0 || value > 0xFFFFFFFFul) {
				return "Delta XTEA invalido (esperado hex de 32 bits, ex.: 9E3779B9): " + xteaDeltaHex;
			}
			xteaDeltaValue = static_cast<uint32_t>(value);
		} catch (const std::exception&) {
			return "Delta XTEA invalido (esperado hex de 32 bits, ex.: 9E3779B9): " + xteaDeltaHex;
		}
	}
	ttrace::crypto::setXteaDelta(xteaDeltaValue);
	spdlog::info("XTEA delta: 0x{:08X}{}", xteaDeltaValue,
	             xteaDeltaValue == ttrace::crypto::XTEA_DEFAULT_DELTA ? " (padrao)" : " (customizado)");

	// 0) Chave privada RSA propria (servidor com key.pem custom). Vem do painel ou da variavel
	// TIBIATRACE_RSA_PRIVATE_KEY; o arquivo e lido aqui e o conteudo nunca vai para o log.
	std::string rsaPrivateKeyPem;
	if (rsaPrivateKeyPath.empty()) {
		if (const char* envPath = std::getenv("TIBIATRACE_RSA_PRIVATE_KEY")) {
			rsaPrivateKeyPath = envPath;
		}
	}
	if (!rsaPrivateKeyPath.empty()) {
		std::ifstream keyFile(rsaPrivateKeyPath, std::ios::binary);
		if (!keyFile) {
			return "Nao foi possivel ler a chave privada RSA em: " + rsaPrivateKeyPath;
		}
		rsaPrivateKeyPem.assign(std::istreambuf_iterator<char>(keyFile), std::istreambuf_iterator<char>());
		ttrace::crypto::RsaContext probe;
		if (!probe.initializeFromPrivateKeyPem(rsaPrivateKeyPem)) {
			return "Chave privada RSA invalida (esperado PEM RSA de 1024 bits sem senha): " + rsaPrivateKeyPath;
		}
	}

	// 1) Validar diretorio
	{
		std::error_code fsError;
		auto packagePath = std::filesystem::path(tibiaDir) / "package.json";
		if (!std::filesystem::exists(packagePath, fsError) || fsError) {
			return "package.json nao encontrado em: " + tibiaDir;
		}
	}

	// 2) Encontrar e carregar appearances
	const auto appearancesFileOpt = findAppearancesFile(tibiaDir);
	if (!appearancesFileOpt.has_value()) {
		return "Arquivo appearances-*.dat nao encontrado em " + tibiaDir + "/assets/";
	}

	auto& itemDb = ttrace::protocol::items::ItemDatabase::getInstance();
	if (!itemDb.loadFromProtobuf(*appearancesFileOpt)) {
		return "Falha ao carregar arquivo appearances: " + *appearancesFileOpt;
	}

	spdlog::info("Item database loaded: {} items", itemDb.getItemCount());

	// 3) Carregar staticdata.dat (opcional)
	const auto staticDataFileOpt = findStaticDataFile(tibiaDir);
	if (staticDataFileOpt) {
		auto& assetProvider = ttrace::extractor::AssetDataProvider::getInstance();
		if (assetProvider.loadStaticData(*staticDataFileOpt)) {
			spdlog::info("Static data loaded: {} monsters, {} bosses", assetProvider.getMonsterCount(),
			             assetProvider.getBossCount());
		}
	}

	// 4) Ler versao do cliente
	const auto clientVersionOpt = readClientVersionFromPackage(tibiaDir);
	if (!clientVersionOpt.has_value()) {
		return "Falha ao ler versao do cliente de package.json";
	}

	const std::string clientVersion = *clientVersionOpt;

	spdlog::info("Versao do cliente: {}", clientVersion);
	spdlog::info("Login.php: {}", loginUrl);
	spdlog::info("Pasta packages: {}", tibiaDir);

	// 5) Criar pasta de gravacao
	const std::string recordsDirectory = "records";
	{
		std::error_code fsError;
		std::filesystem::create_directories(recordsDirectory, fsError);
		if (fsError) {
			return "Nao foi possivel criar pasta 'records': " + fsError.message();
		}
	}

	// 6) Criar componentes do sniffer
	ttrace::protocol::TrafficStats::instance().reset();
	g_sniffer = std::make_unique<SnifferState>();
	g_sniffer->clientVersion = clientVersion;

	g_sniffer->endpointStore = std::make_unique<GameEndpointStore>();

	g_sniffer->gameProxy = std::make_unique<TcpProxy>(io, "127.0.0.1", 0, *g_sniffer->endpointStore, nullptr);

	// Configura o tipo de chave RSA para re-encriptacao
	auto rsaType = static_cast<ttrace::utils::constants::RsaKeyType>(rsaKeyType);
	g_sniffer->gameProxy->setRsaKeyType(rsaType);
	if (!rsaCustomModulus.empty()) {
		g_sniffer->gameProxy->setCustomRsaModulusHex(rsaCustomModulus);
	}
	if (!rsaPrivateKeyPem.empty()) {
		g_sniffer->gameProxy->setRsaPrivateKeyPem(rsaPrivateKeyPem);
		spdlog::info("RSA: usando chave privada propria de {}", rsaPrivateKeyPath);
	}
	spdlog::info("RSA key type configured: {}", rsaKeyType == 0   ? "OpenTibiaServer"
	                                            : rsaKeyType == 1 ? "CipSoft"
	                                                              : "Custom");

	g_sniffer->gameProxy->start();

	const unsigned short gameProxyPort = g_sniffer->gameProxy->listenPort();

	g_sniffer->recorder = std::make_unique<ttrace::recorder::SessionRecorder>(recordsDirectory, clientVersion, loginUrl,
	                                                                          static_cast<int>(gameProxyPort));
	if (!g_sniffer->recorder->ok()) {
		g_sniffer.reset();
		return "Falha ao iniciar SessionRecorder";
	}

	g_sniffer->gameProxy->setRecorder(g_sniffer->recorder.get());

	// Proxy de login so em 127.0.0.1, a nao ser que o usuario peca todas as interfaces (painel ou variavel de ambiente)
	const auto loginListenAddress = ttrace::network::loginProxyListenAddress(
	    loginListenAll, std::getenv(ttrace::network::LOGIN_LISTEN_ALL_ENV));
	asio::ip::tcp::endpoint loginListenEp(loginListenAddress, ttrace::utils::constants::LOGIN_PROXY_LISTEN_PORT);
	if (loginListenAddress.is_unspecified()) {
		spdlog::warn("Proxy HTTP de login escutando em TODAS as interfaces ({}:{}); qualquer maquina da rede pode usa-lo.",
		             loginListenAddress.to_string(), loginListenEp.port());
	} else {
		spdlog::info("Proxy HTTP de login escutando em {}:{}", loginListenAddress.to_string(), loginListenEp.port());
	}
	g_sniffer->loginProxy = std::make_unique<HttpLoginProxy>(io, loginListenEp, loginUrl, static_cast<int>(gameProxyPort),
	                                                         *g_sniffer->endpointStore);
	g_sniffer->loginProxy->start();

	spdlog::info("Sniffer iniciado - Game proxy na porta {}", gameProxyPort);

	// 7) Conectar callback dos parsers ao painel web
	ttrace::web::g_packetNotifier =
	    [&webServer](const std::string& direction, uint8_t opcode, const std::string& opcodeName, size_t packetSize,
	                 const uint8_t* payloadData, size_t payloadLen, const std::string& summary) {
		    ttrace::web::PacketInfo info;
		    info.direction = direction;
		    info.opcode = opcode;
		    info.opcodeName = opcodeName;
		    info.size = packetSize;
		    info.messageId = ttrace::web::g_currentMessageId;

		    // Limpar o summary capturado
		    {
			    std::string cleaned;
			    std::istringstream stream(summary);
			    std::string line;
			    bool firstLine = true;
			    while (std::getline(stream, line)) {
				    if (firstLine) {
					    firstLine = false;
					    continue;
				    }
				    if (line.starts_with("--- "))
					    line = line.substr(4);
				    else if (line.starts_with("- "))
					    line = line.substr(2);
				    while (!line.empty() && (line.front() == ' ' || line.front() == '\t'))
					    line.erase(line.begin());
				    while (!line.empty() && (line.back() == ' ' || line.back() == '\t' || line.back() == '\r'))
					    line.pop_back();
				    if (!line.empty()) {
					    if (!cleaned.empty())
						    cleaned += '\n';
					    cleaned += line;
				    }
			    }
			    info.summary = std::move(cleaned);
		    }

		    // Copiar items e outfits capturados
		    for (const auto& ci : ttrace::web::g_capturedItems) {
			    info.items.push_back({ci.itemId, ci.name, ci.isContainer, ci.isStackable, ci.count});
		    }
		    for (const auto& co : ttrace::web::g_capturedOutfits) {
			    info.outfits.push_back({co.lookType, co.head, co.body, co.legs, co.feet, co.addons, co.mount});
		    }
		    ttrace::web::g_capturedItems.clear();
		    ttrace::web::g_capturedOutfits.clear();

		    // Encaminhar eventos de tracker capturados para agregacao no WebServer
		    if (!ttrace::web::g_capturedExpEvents.empty() || !ttrace::web::g_capturedKillEvents.empty() ||
		        !ttrace::web::g_capturedImpactEvents.empty() || !ttrace::web::g_capturedSupplyEvents.empty() ||
		        !ttrace::web::g_capturedLootEvents.empty() || !ttrace::web::g_capturedPartyEvents.empty() ||
		        !ttrace::web::g_capturedBestiaryEvents.empty() || !ttrace::web::g_capturedPreyEvents.empty() ||
		        !ttrace::web::g_capturedMarketEvents.empty()) {
			    webServer.processTrackerEvents(ttrace::web::g_capturedExpEvents, ttrace::web::g_capturedKillEvents,
			                                   ttrace::web::g_capturedImpactEvents, ttrace::web::g_capturedSupplyEvents,
			                                   ttrace::web::g_capturedLootEvents, ttrace::web::g_capturedPartyEvents,
			                                   ttrace::web::g_capturedBestiaryEvents, ttrace::web::g_capturedPreyEvents,
			                                   ttrace::web::g_capturedMarketEvents);
			    ttrace::web::clearTrackerCaptures();
		    }

		    // Despejo hexadecimal
		    constexpr size_t MAX_HEX_BYTES = 256;
		    size_t hexLen = std::min(payloadLen, MAX_HEX_BYTES);
		    std::string hexDump;
		    hexDump.reserve(hexLen * 2);
		    for (size_t i = 0; i < hexLen; ++i) {
			    hexDump += std::format("{:02X}", payloadData[i]);
		    }
		    info.hexDump = std::move(hexDump);

		    // Carimbo de data/hora
		    auto now = std::chrono::system_clock::now();
		    auto timeT = std::chrono::system_clock::to_time_t(now);
		    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()) % 1000;
		    std::tm tm{};
#ifdef _WIN32
		    localtime_s(&tm, &timeT);
#else
		    localtime_r(&timeT, &tm);
#endif
		    info.timestamp = std::format("{:02d}:{:02d}:{:02d}.{:03d}", tm.tm_hour, tm.tm_min, tm.tm_sec,
		                                 static_cast<int>(ms.count()));

		    webServer.pushPacket(info);
	    };

	// 8) Registrar callback de envio de pacotes
	webServer.setSendPacketCallback([](const std::string& direction, const std::string& hexPayload) -> std::string {
		if (!g_sniffer || !g_sniffer->gameProxy) {
			return "Sniffer nao esta em execucao";
		}

		// Converte hex string para bytes
		if (hexPayload.size() % 2 != 0) {
			return "Hex payload deve ter comprimento par (cada byte = 2 digitos hex)";
		}
		std::vector<uint8_t> payload;
		payload.reserve(hexPayload.size() / 2);
		for (size_t i = 0; i < hexPayload.size(); i += 2) {
			uint8_t byte = 0;
			auto result = std::from_chars(hexPayload.data() + i, hexPayload.data() + i + 2, byte, 16);
			if (result.ec != std::errc{}) {
				return "Hex payload invalido na posicao " + std::to_string(i);
			}
			payload.push_back(byte);
		}

		if (payload.empty()) {
			return "Payload vazio";
		}

		if (!g_sniffer->gameProxy->sendRawPacket(direction, payload)) {
			return "Falha ao enviar pacote (sessao nao ativa?)";
		}

		return "";
	});

	// 9) Atualizar status do dashboard
	ttrace::web::SnifferStatus status;
	status.running = true;
	status.setupRequired = false;
	status.clientVersion = clientVersion;
	webServer.updateStatus(status);

	return "";  // sucesso
}

}  // namespace

// ============================================================================
// Ponto de entrada - Aplicacao somente GUI (sem console)
// ============================================================================

#ifdef _WIN32
// Usar subsistema Windows (sem janela de console)
#pragma comment(linker, "/SUBSYSTEM:WINDOWS")
#pragma comment(linker, "/ENTRY:mainCRTStartup")
#endif

int main() {
	try {
		// 1) Configurar logging somente em arquivo (sem saida no console pois nao ha console)
		{
			auto default_logger = spdlog::default_logger();
			default_logger->sinks().clear();  // Remover sink padrao do console
			auto file_sink = std::make_shared<ttrace::utils::common::FileLoggerSinkMt>();
			default_logger->sinks().push_back(file_sink);
			default_logger->set_level(spdlog::level::info);
		}

		spdlog::info("TibiaTrace GUI iniciado");

		// 2) Criar io_context do ASIO e o WebServer
		asio::io_context io;
		auto ioWorkGuard = asio::make_work_guard(io.get_executor());

		// Porta do painel: 8090, ou TIBIATRACE_WEB_PORT quando a 8090 ja esta em uso por outro programa.
		uint16_t WEB_DASHBOARD_PORT = 8090;
		if (const char* envPort = std::getenv("TIBIATRACE_WEB_PORT")) {
			const int port = std::atoi(envPort);
			if (port > 0 && port < 65536) {
				WEB_DASHBOARD_PORT = static_cast<uint16_t>(port);
			}
		}
		ttrace::web::WebServer webServer(io, WEB_DASHBOARD_PORT, "frontend");

		// 2.1) Adicionar sink de log do sistema via SSE para que o frontend veja mensagens do spdlog
		{
			auto systemLogSink = std::make_shared<ttrace::web::ToolLogSinkMt>(
			    [&webServer](const std::string& level, const std::string& message) {
				    webServer.broadcastSystemLog(level, message);
			    });
			spdlog::default_logger()->sinks().push_back(systemLogSink);
		}

		// 3) Configurar o callback de inicio (chamado quando o usuario envia config pela GUI)
		webServer.setStartCallback([&io, &webServer](const std::string& loginUrl, const std::string& tibiaDir,
		                                             int rsaKeyType, const std::string& rsaCustomModulus,
		                                             const std::string& serverType, const std::string& rsaPrivateKeyPath,
		                                             const std::string& xteaDelta, bool loginListenAll) -> std::string {
			// Configura o tipo de servidor OT antes de iniciar
			ttrace::utils::constants::OPENTIBIASERVER_TYPE = serverType;
			spdlog::info("Server type set to: {}", serverType);
			return startSnifferFromGUI(io, webServer, loginUrl, tibiaDir, rsaKeyType, rsaCustomModulus, rsaPrivateKeyPath,
			                           xteaDelta, loginListenAll);
		});

		// 3.1) Registrar callbacks das ferramentas
		// --- Extrator ---
		webServer.setToolCallback("extractor", [&webServer](const nlohmann::json& config) -> std::string {
			std::string oxrPath = config.value("oxrPath", "");
			std::string tibiaDir = config.value("tibiaDir", "");
			std::string outputDir = config.value("outputDir", "");

			if (oxrPath.empty() || tibiaDir.empty()) {
				return "oxrPath e tibiaDir sao obrigatorios";
			}
			if (!std::filesystem::exists(oxrPath)) {
				return "Arquivo OXR nao encontrado: " + oxrPath;
			}
			auto packagePath = std::filesystem::path(tibiaDir) / "package.json";
			std::error_code fsEc;
			if (!std::filesystem::exists(packagePath, fsEc) || fsEc) {
				return "package.json nao encontrado em: " + tibiaDir;
			}

			// Diretorio de saida padrao a partir do nome do arquivo oxr
			if (outputDir.empty()) {
				outputDir = "extracted_oxr_data/" + std::filesystem::path(oxrPath).stem().string();
			}
			// Evitar sobrescrever
			if (std::filesystem::exists(outputDir)) {
				std::string baseDir = outputDir;
				int suffix = 2;
				while (std::filesystem::exists(outputDir)) {
					outputDir = baseDir + "_" + std::to_string(suffix++);
				}
			}

			webServer.setToolRunning("extractor");

			webServer.launchToolThread([&webServer, oxrPath, tibiaDir, outputDir]() {
				// Criar logger dedicado com sink SSE
				auto previousLogger = spdlog::default_logger();
				auto fileSink = std::make_shared<ttrace::utils::common::FileLoggerSinkMt>();
				auto sseSink = std::make_shared<ttrace::web::ToolLogSinkMt>(
				    [&webServer](const std::string& level, const std::string& message) {
					    webServer.broadcastToolLog("extractor", level, message);
				    });
				auto toolLogger = std::make_shared<spdlog::logger>("tool_extractor",
				                                                   spdlog::sinks_init_list{fileSink, sseSink});
				toolLogger->set_level(spdlog::level::info);
				spdlog::set_default_logger(toolLogger);

				try {
					webServer.broadcastToolStatus("extractor", "running", "Iniciando extracao...");

					// Carregar appearances
					const auto appearancesFileOpt = findAppearancesFile(tibiaDir);
					if (!appearancesFileOpt) {
						webServer.broadcastToolStatus("extractor", "failed",
						                              "Arquivo appearances-*.dat nao encontrado em: " + tibiaDir);
						spdlog::set_default_logger(previousLogger);
						webServer.setToolIdle();
						return;
					}

					auto& itemDb = ttrace::protocol::items::ItemDatabase::getInstance();
					if (!itemDb.loadFromProtobuf(*appearancesFileOpt)) {
						webServer.broadcastToolStatus("extractor", "failed",
						                              "Falha ao carregar appearances: " + *appearancesFileOpt);
						spdlog::set_default_logger(previousLogger);
						webServer.setToolIdle();
						return;
					}
					spdlog::info("Item database loaded: {} items", itemDb.getItemCount());

					// Carregar dados de assets
					auto& assetProvider = ttrace::extractor::AssetDataProvider::getInstance();
					const auto mapFileOpt = findMapFile(tibiaDir);
					if (mapFileOpt) {
						if (assetProvider.loadMapData(*mapFileOpt)) {
							spdlog::info("Asset provider loaded {} NPC positions", assetProvider.getNPCCount());
						}
					}
					const auto staticDataFileOpt = findStaticDataFile(tibiaDir);
					if (staticDataFileOpt) {
						if (assetProvider.loadStaticData(*staticDataFileOpt)) {
							spdlog::info("Asset provider loaded {} monsters, {} bosses", assetProvider.getMonsterCount(),
							             assetProvider.getBossCount());
						}
					}

					// Executar extracao
					ttrace::extractor::Extractor extractor;
					extractor.setAssetDataProvider(&assetProvider);
					bool success = extractor.extract(oxrPath, outputDir);

					// Listar arquivos de saida
					nlohmann::json extra;
					extra["outputDir"] = outputDir;
					extra["files"] = nlohmann::json::array();
					std::error_code ec;
					if (std::filesystem::exists(outputDir, ec)) {
						for (const auto& entry : std::filesystem::recursive_directory_iterator(outputDir, ec)) {
							if (!ec && entry.is_regular_file()) {
								extra["files"].push_back(std::filesystem::relative(entry.path(), outputDir).string());
							}
						}
					}

					if (success) {
						webServer.broadcastToolStatus("extractor", "completed", "Extracao concluida com sucesso!", extra);
					} else {
						webServer.broadcastToolStatus("extractor", "failed", "Falha na extracao", extra);
					}
				} catch (const std::exception& e) {
					webServer.broadcastToolStatus("extractor", "failed", std::string("Erro: ") + e.what());
				}

				// Restaurar logger padrao
				spdlog::set_default_logger(previousLogger);
				webServer.setToolIdle();
			});

			return "";  // iniciado com sucesso
		});

		// --- Informacoes de Assets ---
		webServer.setToolCallback("assets_info", [&webServer](const nlohmann::json& config) -> std::string {
			std::string tibiaDir = config.value("tibiaDir", "");
			if (tibiaDir.empty()) {
				return "tibiaDir e obrigatorio";
			}
			auto packagePath = std::filesystem::path(tibiaDir) / "package.json";
			std::error_code fsEc;
			if (!std::filesystem::exists(packagePath, fsEc) || fsEc) {
				return "package.json nao encontrado em: " + tibiaDir;
			}

			webServer.setToolRunning("assets_info");

			webServer.launchToolThread([&webServer, tibiaDir]() {
				auto previousLogger = spdlog::default_logger();
				auto fileSink = std::make_shared<ttrace::utils::common::FileLoggerSinkMt>();
				auto sseSink = std::make_shared<ttrace::web::ToolLogSinkMt>(
				    [&webServer](const std::string& level, const std::string& message) {
					    webServer.broadcastToolLog("assets_info", level, message);
				    });
				auto toolLogger = std::make_shared<spdlog::logger>("tool_assets_info",
				                                                   spdlog::sinks_init_list{fileSink, sseSink});
				toolLogger->set_level(spdlog::level::info);
				spdlog::set_default_logger(toolLogger);

				const std::string outputDir = "extracted_assets_info";
				nlohmann::json extra;
				extra["outputDir"] = outputDir;
				extra["files"] = nlohmann::json::array();

				try {
					webServer.broadcastToolStatus("assets_info", "running", "Extraindo assets...");

					// 1/6 - Appearances
					const auto appearancesFileOpt = findAppearancesFile(tibiaDir);
					if (!appearancesFileOpt) {
						webServer.broadcastToolStatus("assets_info", "failed", "Arquivo appearances-*.dat nao encontrado");
						spdlog::set_default_logger(previousLogger);
						webServer.setToolIdle();
						return;
					}
					spdlog::info("[1/6] Processando: {}", std::filesystem::path(*appearancesFileOpt).filename().string());
					auto& itemDb = ttrace::protocol::items::ItemDatabase::getInstance();
					if (!itemDb.loadFromProtobuf(*appearancesFileOpt)) {
						webServer.broadcastToolStatus("assets_info", "failed", "Falha ao carregar appearances");
						spdlog::set_default_logger(previousLogger);
						webServer.setToolIdle();
						return;
					}
					std::string itemsXmlPath = outputDir + "/items-appearances.xml";
					if (itemDb.exportAllItemsToFile(itemsXmlPath)) {
						spdlog::info("  -> items-appearances.xml ({} items)", itemDb.getItemCount());
						extra["files"].push_back("items-appearances.xml");
					}

					// 2/6 - Map
					const auto mapFileOpt = findMapFile(tibiaDir);
					if (mapFileOpt) {
						spdlog::info("[2/6] Processando: {}", std::filesystem::path(*mapFileOpt).filename().string());
						std::string mapXmlPath = outputDir + "/map.xml";
						if (exportMapToFile(*mapFileOpt, mapXmlPath)) {
							spdlog::info("  -> map.xml");
							extra["files"].push_back("map.xml");
						}
					} else {
						spdlog::warn("[2/6] Arquivo map-*.dat nao encontrado");
					}

					// 3/6 - Static Map Data
					const auto staticMapFileOpt = findStaticMapDataFile(tibiaDir);
					if (staticMapFileOpt) {
						spdlog::info("[3/6] Processando: {}", std::filesystem::path(*staticMapFileOpt).filename().string());
						std::string staticMapXmlPath = outputDir + "/staticmapdata.xml";
						if (exportMapToFile(*staticMapFileOpt, staticMapXmlPath)) {
							spdlog::info("  -> staticmapdata.xml");
							extra["files"].push_back("staticmapdata.xml");
						}
					} else {
						spdlog::warn("[3/6] Arquivo staticmapdata-*.dat nao encontrado");
					}

					// 4/6 - Sounds
					const auto soundsFileOpt = findSoundsFile(tibiaDir);
					if (soundsFileOpt) {
						spdlog::info("[4/6] Processando: {}", std::filesystem::path(*soundsFileOpt).filename().string());
						std::string soundsXmlPath = outputDir + "/sounds.xml";
						if (exportSoundsToFile(*soundsFileOpt, soundsXmlPath)) {
							spdlog::info("  -> sounds.xml");
							extra["files"].push_back("sounds.xml");
						}
					} else {
						spdlog::warn("[4/6] Arquivo sounds-*.dat nao encontrado");
					}

					// 5/6 - Static Data
					const auto staticDataFileOpt = findStaticDataFile(tibiaDir);
					if (staticDataFileOpt) {
						spdlog::info("[5/6] Processando: {}", std::filesystem::path(*staticDataFileOpt).filename().string());
						if (exportStaticDataToFile(*staticDataFileOpt, outputDir)) {
							extra["files"].push_back("staticdata/*.xml");
						}
					} else {
						spdlog::warn("[5/6] Arquivo staticdata-*.dat nao encontrado");
					}

					// 6/6 - Appearance Lists
					spdlog::info("[6/6] Exportando listas de appearances...");
					if (exportEffectsListToFile(outputDir + "/effects-list.txt")) {
						spdlog::info("  -> effects-list.txt");
						extra["files"].push_back("effects-list.txt");
					}
					if (exportMissilesListToFile(outputDir + "/missiles-list.txt")) {
						spdlog::info("  -> missiles-list.txt");
						extra["files"].push_back("missiles-list.txt");
					}
					if (exportOutfitsListToFile(outputDir + "/outfits-list.txt")) {
						spdlog::info("  -> outfits-list.txt");
						extra["files"].push_back("outfits-list.txt");
					}
					if (exportObjectsListToFile(outputDir + "/objects-list.txt")) {
						spdlog::info("  -> objects-list.txt");
						extra["files"].push_back("objects-list.txt");
					}

					spdlog::info("Processamento concluido!");
					webServer.broadcastToolStatus("assets_info", "completed", "Extracao de assets concluida!", extra);

				} catch (const std::exception& e) {
					webServer.broadcastToolStatus("assets_info", "failed", std::string("Erro: ") + e.what());
				}

				spdlog::set_default_logger(previousLogger);
				webServer.setToolIdle();
			});

			return "";
		});

		// --- Extrator Proto ---
		webServer.setToolCallback("proto_extractor", [&webServer](const nlohmann::json& config) -> std::string {
			std::string executablePath = config.value("executablePath", "");
			std::string outputDir = config.value("outputDir", "");
			std::string packagesDir = config.value("packagesDir", "");

			if (executablePath.empty()) {
				return "executablePath e obrigatorio";
			}
			if (!std::filesystem::exists(executablePath)) {
				return "Executavel nao encontrado: " + executablePath;
			}
			if (outputDir.empty()) {
				outputDir = "extracted_proto_output";
			}

			webServer.setToolRunning("proto_extractor");

			webServer.launchToolThread([&webServer, executablePath, outputDir, packagesDir]() {
				auto previousLogger = spdlog::default_logger();
				auto fileSink = std::make_shared<ttrace::utils::common::FileLoggerSinkMt>();
				auto sseSink = std::make_shared<ttrace::web::ToolLogSinkMt>(
				    [&webServer](const std::string& level, const std::string& message) {
					    webServer.broadcastToolLog("proto_extractor", level, message);
				    });
				auto toolLogger = std::make_shared<spdlog::logger>("tool_proto_extractor",
				                                                   spdlog::sinks_init_list{fileSink, sseSink});
				toolLogger->set_level(spdlog::level::info);
				spdlog::set_default_logger(toolLogger);

				nlohmann::json extra;
				extra["outputDir"] = outputDir;
				extra["files"] = nlohmann::json::array();

				try {
					webServer.broadcastToolStatus("proto_extractor", "running", "Extraindo .proto...");

					ttrace::extractor::proto::ProtoExtractor extractor;
					bool success = extractor.extractFromExecutable(executablePath, outputDir);

					// Inferir staticdata.proto se o diretorio de pacotes foi fornecido
					if (!packagesDir.empty()) {
						auto staticDataFile = findStaticDataFile(packagesDir);
						if (staticDataFile) {
							spdlog::info("Gerando staticdata.proto com estrutura conhecida...");
							std::string staticDataProtoContent = R"(// Extracted from Tibia client by TibiaTrace ProtoExtractor
// Original file: staticdata.proto

syntax = "proto2";

package tibia.protobuf.staticdata;

message StaticData {
  repeated Monster monster = 1;
  repeated Achievement achievements = 2;
  repeated House house = 3;
  repeated Boss boss = 4;
  repeated Quest quest = 5;
}

message Colors {
  optional uint32 lookhead = 1;
  optional uint32 lookbody = 2;
  optional uint32 looklegs = 3;
  optional uint32 lookfeet = 4;
}

message Appearance_Type {
  optional uint32 outfittype = 1;
  optional Colors colors = 2;
  optional uint32 outfitaddon = 3;
  optional uint32 itemtype = 4;
}

message Monster {
  optional uint32 raceid = 1;
  optional string name = 2;
  optional Appearance_Type appearance_type = 3;
}

message Achievement {
  optional uint32 achievement_id = 1;
  optional string name = 2;
  optional string description = 3;
  optional uint32 grade = 4;
}

message HousePosition {
  optional uint32 pos_x = 1;
  optional uint32 pos_y = 2;
  optional uint32 pos_z = 3;
}

message House {
  optional uint32 house_id = 1;
  optional string name = 2;
  optional string unknownstring = 3;
  optional uint32 price = 4;
  optional uint32 beds = 5;
  optional HousePosition housePosition = 6;
  optional uint32 size_sqm = 7;
  optional bool guildhall = 8;
  optional string city = 9;
  optional bool shop = 10;
}

message Boss {
  optional uint32 id = 1;
  optional string name = 2;
  optional Appearance_Type appearance_type = 3;
}

message Quest {
  optional uint32 id = 1;
  optional string name = 2;
}
)";
							std::string staticDataProtoPath = outputDir + "/staticdata.proto";
							std::ofstream outFile(staticDataProtoPath);
							if (outFile) {
								outFile << staticDataProtoContent;
								outFile.close();
								spdlog::info("Gerado: staticdata.proto (estrutura conhecida)");
							}
						}
					}

					// Listar arquivos de saida
					std::error_code ec;
					if (std::filesystem::exists(outputDir, ec)) {
						for (const auto& entry : std::filesystem::directory_iterator(outputDir, ec)) {
							if (!ec && entry.path().extension() == ".proto") {
								extra["files"].push_back(entry.path().filename().string());
							}
						}
					}

					if (success) {
						webServer.broadcastToolStatus("proto_extractor", "completed", "Extracao de .proto concluida!", extra);
					} else {
						webServer.broadcastToolStatus("proto_extractor", "failed", "Falha na extracao de .proto", extra);
					}
				} catch (const std::exception& e) {
					webServer.broadcastToolStatus("proto_extractor", "failed", std::string("Erro: ") + e.what());
				}

				spdlog::set_default_logger(previousLogger);
				webServer.setToolIdle();
			});

			return "";
		});

		webServer.start();

		// 4) Tratamento de sinais
		asio::signal_set signals(io);
#ifdef _WIN32
		signals.add(SIGINT);
		signals.add(SIGTERM);
#else
		signals.add(SIGINT);
		signals.add(SIGTERM);
		signals.add(SIGHUP);
#endif
		auto shutdownFn = [&]() {
			spdlog::info("Encerrando ...");
			// Garante que os ultimos quadros da gravacao .oxr chegaram ao disco
			if (g_sniffer && g_sniffer->recorder) {
				g_sniffer->recorder->flush();
			}
			ttrace::web::g_packetNotifier = nullptr;
			webServer.stop();
			ioWorkGuard.reset();
			io.stop();
		};

		signals.async_wait([&](const std::error_code&, int) {
			shutdownFn();
#ifdef _WIN32
			ttrace::web::requestWebViewClose();
#endif
		});

#ifdef _WIN32
		// 5) ASIO roda em thread de fundo, WebView2 na thread principal
		std::thread asioThread([&io]() {
			try {
				io.run();
			} catch (const std::exception& e) {
				spdlog::error("Excecao na thread ASIO: {}", e.what());
			} catch (...) {
				spdlog::error("Excecao desconhecida na thread ASIO");
			}
		});

		ttrace::web::WebViewWindowConfig wvConfig;
		wvConfig.title = "TibiaTrace";
		wvConfig.url = std::format("http://localhost:{}", WEB_DASHBOARD_PORT);
		wvConfig.width = 1400;
		wvConfig.height = 900;

		int wvResult = ttrace::web::runWebViewWindow(wvConfig, [&shutdownFn]() { shutdownFn(); });

		if (wvResult != 0) {
			// WebView2 nao disponivel - mostrar erro e sair
			spdlog::error("WebView2 nao disponivel (Edge WebView2 Runtime instalado?)");
			MessageBoxW(nullptr,
			            L"Edge WebView2 Runtime nao encontrado.\n\n"
			            L"Instale o Microsoft Edge WebView2 Runtime para usar o TibiaTrace.\n"
			            L"Download: https://developer.microsoft.com/en-us/microsoft-edge/webview2/",
			            L"TibiaTrace - Erro", MB_OK | MB_ICONERROR);
			shutdownFn();
		}

		asioThread.join();
#else
		// Linux: modo console como alternativa
		io.run();
#endif

		// 6) Limpeza
		g_sniffer.reset();
		spdlog::info("TibiaTrace encerrado.");
		spdlog::shutdown();

		return 0;

	} catch (const std::exception& e) {
		spdlog::error("Falha fatal: {}", e.what());
		spdlog::shutdown();
#ifdef _WIN32
		std::wstring msg = L"Erro fatal: ";
		std::string what = e.what();
		msg += std::wstring(what.begin(), what.end());
		MessageBoxW(nullptr, msg.c_str(), L"TibiaTrace - Erro", MB_OK | MB_ICONERROR);
#endif
		return 1;
	} catch (...) {
		spdlog::error("Falha fatal desconhecida.");
		spdlog::shutdown();
		return 1;
	}
}
