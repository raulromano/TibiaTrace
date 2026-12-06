#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace ttrace::utils::constants {

/// Tipo de servidor / fonte do protocolo ("TFS", "CANARY" ou "CIPSOFT").
/// CIPSOFT = comportamento observado no cliente CipSoft Real Tibia 15.24+
/// (alguns pacotes diferem do Canary classico — ver docs/LOGIN_SEQUENCE.md).
/// Configuravel em runtime pela GUI antes de iniciar o sniffer.
inline std::string OPENTIBIASERVER_TYPE = "TFS";

// ============================================================================
// Configuracao de Log de Pacotes
// ============================================================================

// Alternancia global para todo log de pacotes (pacotes do servidor e do cliente)
// Defina como false para desativar TODO o log de pacotes de uma vez
constexpr bool PACKET_LOGGING_ENABLED = true;

// Alternancia global para log de pacotes do servidor
// Defina como false para desativar TODO o log de pacotes do servidor
constexpr bool SERVER_PACKET_LOGGING_ENABLED = true;

// Alternancia global para log de pacotes do cliente
// Defina como false para desativar TODO o log de pacotes do cliente
constexpr bool CLIENT_PACKET_LOGGING_ENABLED = true;

// Alternancia global para exibicao de espacadores (separador visual entre pacotes)
// Defina como false para desativar TODOS os espacadores de uma vez
constexpr bool PACKET_SPACER_ENABLED = true;

// ============================================================================
// Constantes da Aplicacao
// ============================================================================

// Porta de escuta do proxy de login
constexpr uint16_t LOGIN_PROXY_LISTEN_PORT = 8888;

// ============================================================================
// Chaves RSA - Chaves compativeis com OpenTibia
// ============================================================================

// Chaves RSA do Canary/OTServ (primos p e q)
// Estas sao as chaves padrao usadas pelo Canary e pela maioria dos servidores OT
constexpr const char* CANARY_RSA_P = "142996239624163995200701773828988955507954033454661532174705160829347375827760388"
                                     "82967213386204600674145392845853859217990626450972452084065728686565928113";
constexpr const char* CANARY_RSA_Q = "763097919597040472189120184779200212553540129277912393720744757459669278851364717"
                                     "9235335529307251350570728407373705564708871762033017096809910315212884101";

// ============================================================================
// Chaves RSA - Servidor (usadas para re-encriptacao)
// ============================================================================

// Modulo da chave publica RSA do OpenTibiaServer (Canary/OTServ)
constexpr const char* OPENTIBIA_RSA_PUBLIC_KEY_MODULUS_HEX =
    "9B646903B45B07AC956568D87353BD7165139DD7940703B03E6DD079399661B4"
    "A837AA60561D7CCB9452FA0080594909882AB5BCA58A1A1B35F8B1059B72B1212"
    "611C6152AD3DBB3CFBEE7ADC142A75D3D75971509C321C5C24A5BD51FD460F01B"
    "4E15BEB0DE1930528A5D3F15C1E3CBF5C401D6777E10ACAAB33DBE8D5B7FF5";

// Modulo da chave publica RSA oficial da CipSoft (Real Tibia)
constexpr const char* CIPSOFT_RSA_PUBLIC_KEY_MODULUS_HEX =
    "BC27F992A96B8E2A43F4DFBE1CEF8FD51CF43D2803EE34FBBD8634D8B4FA32F7"
    "D9D9E159978DD29156D62F4153E9C5914263FC4986797E12245C1A6C4531EFE4"
    "8A6F7C2EFFFFF18F2C9E1C504031F3E4A2C788EE96618FFFCEC2C3E5BFAFAF74"
    "3B3FC7A872EE60A52C29AA688BDAF8692305312882F1F66EE9D8AEB7F84B1949";

constexpr unsigned long TIBIA_RSA_PUBLIC_KEY_EXPONENT = 65537ul;

// Tipos de chave RSA para selecao na interface
enum class RsaKeyType : uint8_t { OpenTibiaServer = 0, CipSoft = 1, Custom = 2 };

// Retorna o modulo RSA hex correspondente ao tipo
inline const char* getRsaModulusForKeyType(RsaKeyType type) {
	switch (type) {
	case RsaKeyType::CipSoft:
		return CIPSOFT_RSA_PUBLIC_KEY_MODULUS_HEX;
	case RsaKeyType::OpenTibiaServer:
	default:
		return OPENTIBIA_RSA_PUBLIC_KEY_MODULUS_HEX;
	}
}

// ============================================================================
// Constantes do Protocolo de Rede
// ============================================================================

// Tamanho do bloco RSA em bytes
constexpr size_t RSA_BLOCK_SIZE = 128;

// ============================================================================
// Gravacao .oxr
// ============================================================================

// Politica de flush do gravador: o buffer vai para o sistema operacional a cada
// RECORDER_FLUSH_EVERY_FRAMES quadros ou, no maximo, a cada RECORDER_FLUSH_INTERVAL_MS
// (uma thread de fundo garante o flush mesmo quando o trafego para). Um crash perde
// no maximo a ultima fracao de segundo da sessao.
constexpr uint32_t RECORDER_FLUSH_EVERY_FRAMES = 64;
constexpr uint32_t RECORDER_FLUSH_INTERVAL_MS = 250;

// ============================================================================
// Limites do proxy TCP
// ============================================================================

// Teto dos buffers de acumulacao (cliente e servidor) de cada sessao. Se um lado
// mandar mais do que isso sem formar um pacote, a sessao e encerrada em vez de
// crescer a memoria sem limite.
constexpr size_t MAX_ACCUMULATION_BUFFER_SIZE = 4 * 1024 * 1024;

// Maior tamanho de dados (blocos XTEA * 8) aceito no header [u16 blocos][u32 seq] de
// um pacote. O campo permite ate ~512 KiB, mas nenhum servidor envia mensagens
// desse tamanho; acima disso o stream esta dessincronizado.
constexpr size_t MAX_DECLARED_PACKET_SIZE = 128 * 1024;

// ============================================================================
// Constantes de Itens do Protocolo Tibia
// ============================================================================

// Marcadores de ID de item invalido
constexpr uint16_t INVALID_ITEM_ID = 0xFFFF;
constexpr uint16_t EMPTY_ITEM_ID = 0;

// ============================================================================
// Constantes de Tipos de Criaturas do Tibia
// ============================================================================

constexpr uint8_t CREATURE_TYPE_PLAYER = 0;
constexpr uint8_t CREATURE_TYPE_MONSTER = 1;
constexpr uint8_t CREATURE_TYPE_NPC = 2;
constexpr uint8_t CREATURE_TYPE_SUMMON_OWN = 3;
constexpr uint8_t CREATURE_TYPE_SUMMON_OTHER = 4;

// ============================================================================
// Constantes do Protocolo de Mapa do Tibia
// ============================================================================

// Dimensoes da area de visao do mapa (baseado no protocolo Canary/TFS)
// A area de visao do cliente define quantos tiles sao visiveis ao redor do jogador
constexpr int32_t MAP_MAX_CLIENT_VIEW_PORT_X = 8;  // 8 tiles para esquerda/direita
constexpr int32_t MAP_MAX_CLIENT_VIEW_PORT_Y = 6;  // 6 tiles para cima/baixo

constexpr int32_t MAP_RANGE_RIGHT = MAP_MAX_CLIENT_VIEW_PORT_X + 1;
constexpr int32_t MAP_RANGE_LEFT = MAP_MAX_CLIENT_VIEW_PORT_X;
constexpr int32_t MAP_RANGE_TOP = MAP_MAX_CLIENT_VIEW_PORT_Y;
constexpr int32_t MAP_RANGE_BOTTOM = MAP_MAX_CLIENT_VIEW_PORT_Y + 1;

// Dimensoes totais do mapa enviadas na descricao completa do mapa (0x64)
// Formula: (area de visao + 1) * 2 para cobrir ambos os lados mais o centro
constexpr int32_t MAP_WIDTH = (MAP_MAX_CLIENT_VIEW_PORT_X + 1) * 2;   // 18 tiles
constexpr int32_t MAP_HEIGHT = (MAP_MAX_CLIENT_VIEW_PORT_Y + 1) * 2;  // 14 tiles

// Constantes de camada/andar do mapa
constexpr int8_t MAP_MAX_LAYERS = 16;         // Numero total de andares (0-15)
constexpr int8_t MAP_INIT_SURFACE_LAYER = 7;  // Nivel da superficie (andar terreo)
constexpr int8_t MAP_LAYER_VIEW_LIMIT = 2;    // Quantos andares acima/abaixo sao visiveis

}  // namespace ttrace::utils::constants
