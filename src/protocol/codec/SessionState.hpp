#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "crypto/Compression.hpp"
#include "crypto/Xtea.hpp"
#include "utils/Constants.hpp"

namespace ttrace::protocol::codec {

struct SessionState {
	bool encryptionXteaEnabled = false;
	bool sequencedPackets = true;  // Tibia 14.05+

	// Sequence number tracking for packet injection
	// Tracks the last sequence number seen in each direction
	uint32_t lastClientToServerSequence = 0;
	uint32_t lastServerToClientSequence = 0;

	// Offset adicionado ao sequence number dos pacotes reais do cliente
	// apos injecao de pacotes. Cada pacote injetado client->server incrementa este offset.
	uint32_t clientToServerSeqOffset = 0;
	// Mesmo para server->client
	uint32_t serverToClientSeqOffset = 0;

	bool firstMessageServerToClient = true;
	bool firstMessageClientToServer = true;

	ttrace::crypto::XteaKey xtea{};

	uint16_t protocolVersion = 1511;

	// Streams de compressão para cada direção
	ttrace::crypto::CompressionStream compressionClientToServer;
	ttrace::crypto::CompressionStream compressionServerToClient;

	// Modo de compressao auto-detectado por direcao na primeira vez que um
	// pacote comprimido aparece. Canary/OTServ usam PerPacket; CipSoft Real
	// Tibia 15.x usa Stream. O parser tenta PerPacket primeiro e cai para
	// Stream se falhar, fixando o modo a partir dali.
	ttrace::crypto::CompressionMode compressionModeClientToServer = ttrace::crypto::CompressionMode::Unknown;
	ttrace::crypto::CompressionMode compressionModeServerToClient = ttrace::crypto::CompressionMode::Unknown;

	// Quantidade de bytes ja encaminhados ao servidor antes do parse completo
	// (ex: server name prefix "Ombra\n" encaminhado enquanto acumulava dados)
	size_t clientBytesAlreadyForwarded = 0;

	// Buffer de acumulação para pacotes incompletos do cliente
	std::vector<uint8_t> clientAccumulationBuffer;

	// Buffer de acumulação para pacotes incompletos do servidor
	std::vector<uint8_t> serverAccumulationBuffer;

	// Nome do personagem extraído do primeiro pacote do cliente (CLIENT_PENDING_GAME)
	std::string characterName;

	// Tipo de chave RSA para re-encriptacao (selecionado pela GUI)
	ttrace::utils::constants::RsaKeyType rsaKeyType = ttrace::utils::constants::RsaKeyType::OpenTibiaServer;

	// Modulo RSA customizado (usado quando rsaKeyType == Custom)
	std::string customRsaModulusHex;

	// Chave privada RSA em PEM (conteudo, nao o caminho) para servidores com chave propria. Vazio = primos do Canary
	std::string rsaPrivateKeyPem;

	void initCompression();
	void endCompression();
};

}  // namespace ttrace::protocol::codec
