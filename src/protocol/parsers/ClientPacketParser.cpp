#include "protocol/OTClientFeatureManager.hpp"
#include "protocol/parsers/ClientPacketParser.hpp"

#include "crypto/Rsa.hpp"
#include "crypto/Xtea.hpp"
#include "protocol/enums/ClientOpcodeConfig.hpp"
#include "protocol/enums/ClientOpcodes.hpp"
#include "protocol/parsers/ClientPackets.hpp"
#include "protocol/parsers/NetworkMessage.hpp"
#include "recorder/Recorder.hpp"
#include "utils/Common.hpp"
#include "utils/Constants.hpp"

using ttrace::protocol::enums::ClientOpcode;
using ttrace::protocol::enums::shouldAddClientSpacer;

namespace {

bool tryTranslateClientLoginRsa(
    std::vector<uint8_t>& payloadBufferWithBlockRsaEncrypted, size_t rsaBlockPositionStartInPayload,
    ttrace::crypto::XteaKey& xteaKeys, std::vector<uint8_t>& payloadBufferWithBlockRsa,
    ttrace::utils::constants::RsaKeyType rsaKeyType = ttrace::utils::constants::RsaKeyType::OpenTibiaServer,
    const std::string& customRsaModulusHex = "", const std::string& rsaPrivateKeyPem = "") {
	// Determina qual modulo RSA usar para re-encriptacao
	const char* rsaModulus = nullptr;
	std::string customModulusCopy;
	if (rsaKeyType == ttrace::utils::constants::RsaKeyType::Custom && !customRsaModulusHex.empty()) {
		customModulusCopy = customRsaModulusHex;
		rsaModulus = customModulusCopy.c_str();
	} else {
		rsaModulus = ttrace::utils::constants::getRsaModulusForKeyType(rsaKeyType);
	}

	spdlog::info("[{}] Using RSA key type: {} (modulus starts with: {:.16}...)", __FUNCTION__,
	             rsaKeyType == ttrace::utils::constants::RsaKeyType::OpenTibiaServer ? "OpenTibiaServer"
	             : rsaKeyType == ttrace::utils::constants::RsaKeyType::CipSoft       ? "CipSoft"
	                                                                                 : "Custom",
	             rsaModulus);

	// Inicializa contexto RSA com chaves OpenTibia e chave publica do servidor destino
	// Servidor com chave propria (key.pem): a chave privada descriptografa e, sem modulo Custom, a parte publica dela
	// re-encripta. Sem PEM, vale o par padrao do Canary como antes.
	ttrace::crypto::RsaContext rsa;
	const bool rsaReady =
	    !rsaPrivateKeyPem.empty()
	        ? rsa.initializeFromPrivateKeyPem(rsaPrivateKeyPem,
	                                          rsaKeyType == ttrace::utils::constants::RsaKeyType::Custom ? rsaModulus
	                                                                                                      : nullptr,
	                                          ttrace::utils::constants::TIBIA_RSA_PUBLIC_KEY_EXPONENT)
	        : rsa.initialize(ttrace::utils::constants::CANARY_RSA_P, ttrace::utils::constants::CANARY_RSA_Q, rsaModulus,
	                         ttrace::utils::constants::TIBIA_RSA_PUBLIC_KEY_EXPONENT);
	if (!rsaReady) {
		spdlog::error("[{}] Failed to initialize RSA context", __FUNCTION__);
		return false;
	}

	// Verifica tamanho do buffer
	if (payloadBufferWithBlockRsaEncrypted.size() <
	    rsaBlockPositionStartInPayload + ttrace::utils::constants::RSA_BLOCK_SIZE) {
		spdlog::warn("[{}] Incomplete RSA block: need {} bytes", __FUNCTION__, ttrace::utils::constants::RSA_BLOCK_SIZE);
		return false;
	}

	// Descriptografa o bloco RSA
	std::vector<uint8_t> decryptedRsaBlock(ttrace::utils::constants::RSA_BLOCK_SIZE);
	int decryptedLength = rsa.decryptClientBlock(&payloadBufferWithBlockRsaEncrypted[rsaBlockPositionStartInPayload],
	                                             decryptedRsaBlock.data());

	if (decryptedLength != static_cast<int>(ttrace::utils::constants::RSA_BLOCK_SIZE)) {
		spdlog::warn("[{}] RSA decryption failed or unexpected length: {} bytes", __FUNCTION__, decryptedLength);
		return false;
	}

	spdlog::info("RSA decrypted successfully, length: {}", decryptedLength);

	// Valida estrutura do bloco descriptografado
	if (decryptedRsaBlock[0] != 0x00) {
		spdlog::warn("[{}] RSA block missing leading zero byte", __FUNCTION__);
		return false;
	}

	// Extrai chave XTEA (16 bytes após o 0x00)
	// Estrutura: Byte 0: 0x00, Bytes 1-16: XTEA key, Resto: dados de login
	const uint8_t* xteaKeyData = &decryptedRsaBlock[1];
	xteaKeys.setXteaKeys(xteaKeyData);

	// A chave XTEA da sessao nunca vai para o log.
	spdlog::debug("XTEA key extracted from RSA block.");

	// Re-encripta com chave publica do servidor destino (selecionada pela GUI)
	std::vector<uint8_t> reencryptedRsaBlock(ttrace::utils::constants::RSA_BLOCK_SIZE);
	int encryptedLength = rsa.encryptForOfficialServer(decryptedRsaBlock.data(), reencryptedRsaBlock.data());

	if (encryptedLength != static_cast<int>(ttrace::utils::constants::RSA_BLOCK_SIZE)) {
		spdlog::warn("[{}] Re-encryption failed: got {} bytes instead of {}", __FUNCTION__, encryptedLength,
		             ttrace::utils::constants::RSA_BLOCK_SIZE);
		return false;
	}

	// Substitui blocos RSA nos buffers
	std::copy(reencryptedRsaBlock.begin(), reencryptedRsaBlock.end(),
	          payloadBufferWithBlockRsaEncrypted.begin() + rsaBlockPositionStartInPayload);
	std::copy(decryptedRsaBlock.begin(), decryptedRsaBlock.end(),
	          payloadBufferWithBlockRsa.begin() + rsaBlockPositionStartInPayload);

	return true;
}

size_t skipServerNamePrefix(const std::vector<uint8_t>& buffer) {
	const size_t maxScan = (buffer.size() < 256) ? buffer.size() : 256;
	size_t newlinePos = SIZE_MAX;

	for (size_t i = 0; i < maxScan; ++i) {
		if (buffer[i] == '\n') {
			newlinePos = i;
			break;
		}
	}

	// Nenhum \n encontrado - nao tem prefixo de server name
	if (newlinePos == SIZE_MAX) {
		spdlog::info("[skipServerNamePrefix] No '\\n' found in first {} bytes - no server name prefix.", maxScan);
		return 0;
	}

	// Verifica se os bytes antes do \n sao texto ASCII printable (server name real)
	bool allPrintable = true;
	for (size_t i = 0; i < newlinePos; ++i) {
		if (buffer[i] < 0x20 || buffer[i] > 0x7E) {
			allPrintable = false;
			break;
		}
	}

	// Monta a string dos bytes antes do \n para debug
	std::string prefixStr(buffer.begin(), buffer.begin() + newlinePos);
	std::string prefixHex;
	for (size_t i = 0; i < newlinePos && i < 32; ++i) {
		char hexBuf[8];
		snprintf(hexBuf, sizeof(hexBuf), "%02X ", buffer[i]);
		prefixHex += hexBuf;
	}

	spdlog::info("[skipServerNamePrefix] Found '\\n' at position {}. Bytes before: [{}]. "
	             "As string: \"{}\". All printable ASCII: {}. "
	             "Remaining bytes after skip: {}",
	             newlinePos, prefixHex, allPrintable ? prefixStr : "(binary data)", allPrintable ? "YES" : "NO",
	             buffer.size() - (newlinePos + 1));

	if (!allPrintable) {
		// Os bytes antes do \n nao sao texto - o \n e um byte binario, nao um delimitador
		spdlog::warn("[skipServerNamePrefix] '\\n' at position {} is NOT a server name delimiter (binary data before it). "
		             "Treating as no server name prefix.",
		             newlinePos);
		return 0;
	}

	// Server name vazio (buffer comeca com \n) - provavelmente nao e um server name real
	if (newlinePos == 0) {
		spdlog::warn("[skipServerNamePrefix] '\\n' at position 0 - empty server name, skipping anyway.");
		return 1;
	}

	// Verifica se sobra dados suficientes apos o skip (minimo 6 bytes para header)
	size_t remaining = buffer.size() - (newlinePos + 1);
	if (remaining < 6) {
		spdlog::warn("[skipServerNamePrefix] After skipping server name \"{}\", only {} bytes remain (need at least 6). "
		             "Might be incomplete data - skipping server name anyway.",
		             prefixStr, remaining);
	}

	spdlog::info("[skipServerNamePrefix] Skipping server name prefix: \"{}\" ({} bytes)", prefixStr, newlinePos);
	return newlinePos + 1;
}

bool extractOpcodeAndPayloadInClientMessage(const std::vector<uint8_t>& messageBuffer, uint8_t& opcode,
                                            std::vector<uint8_t>& payloadBufferWithBlockRsaEncrypted) {
	payloadBufferWithBlockRsaEncrypted.clear();

	// Pula o prefixo "serverName\n" se existir
	size_t position = skipServerNamePrefix(messageBuffer);

	if (messageBuffer.size() - position == 0) {
		spdlog::info("[{}] Server Name Skipped.", __FUNCTION__, messageBuffer.size(), position);
		ttrace::utils::common::hexdumpPacketOne("debug", "[extractOpcodeAndPayloadInClientMessage][Complete Payload]",
		                                        messageBuffer.data(), messageBuffer.size(), false, true);
		return false;
	}

	// cabecalho minimo: 2 bytes (blocksSize) + 4 bytes (seq+flags)
	if (messageBuffer.size() - position < 6) {
		spdlog::error("[{}] messageBuffer.size() [{}] - position [{}] < 6.", __FUNCTION__, messageBuffer.size(), position);
		ttrace::utils::common::hexdumpPacketOne("error", "[extractOpcodeAndPayloadInClientMessage][Complete Payload]",
		                                        messageBuffer.data(), messageBuffer.size(), true, false);
		return false;
	}

	// Le o header da mensagem
	const uint16_t blocksSize = ttrace::utils::common::readU16LittleEndian(&messageBuffer[position]);
	position += 2;

	const uint32_t sequenceAndFlags = ttrace::utils::common::readU32LittleEndian(&messageBuffer[position]);
	position += 4;

	// Calcula tamanho do bloco de dados (cada bloco tem 8 bytes)
	const size_t packetSize = static_cast<size_t>(blocksSize) * 8ull;

	if (packetSize == 0 || position + packetSize > messageBuffer.size()) {
		spdlog::error("[{}] packetSize == 0 || position + packetSize > messageBuffer.size().", __FUNCTION__);
		return false;
	}

	// Primeiro byte do bloco de dados E o tamanho do padding (bytes lixos)
	const uint8_t paddingSize = messageBuffer[position];

	opcode = messageBuffer[position + 1];

	// Valida o padding (maximo 7 bytes)
	if (paddingSize > 7 || packetSize < static_cast<size_t>(1 + paddingSize)) {
		spdlog::error("[{}] paddingSize > 7 || packetSize < static_cast<size_t>(1 + paddingSize).", __FUNCTION__);
		return false;
	}

	const uint8_t bytePadding = 1;

	// Calcula tamanho do payload (sem o byte de padding e sem o padding em si)
	const size_t payloadSize = packetSize - bytePadding - paddingSize;
	const uint8_t* payloadStart = &messageBuffer[position + bytePadding];

	spdlog::debug("[{}] First ClientToServer envelope unwrapped: blocks = {}, sequenceAndFlags {}, packetSize = {}, "
	              "paddingSize = {}, payloadSize = {}",
	              __FUNCTION__, blocksSize, sequenceAndFlags, packetSize, static_cast<unsigned>(paddingSize),
	              payloadSize);

	// Copia o payload extraido
	payloadBufferWithBlockRsaEncrypted.assign(payloadStart, payloadStart + payloadSize);

	return true;
}

bool analyzeClientFirstMessage(const std::vector<uint8_t>& payloadBufferWithBlockRsaEncrypted,
                               size_t& rsaBlockPositionStart, uint16_t& version) {
	NetworkMessage msg(1511, payloadBufferWithBlockRsaEncrypted);

	msg.getU8();  // opcode - pular
	uint16_t operatingSystem = msg.getU16();
	uint16_t protocolVersion = msg.getU16();
	version = protocolVersion;
	uint32_t clientVersion = msg.getU32();

	std::string clientVersionString = msg.getString();
	std::string assetHashIdentifier = msg.getString();
	uint8_t gamePreviewState = msg.getU8();

	spdlog::debug("[Client -> Server][ClientLogin] OperatingSystem = {}, Protocol = {}, ClientVersion = {}, "
	              "VersionString = '{}', AssetHashIdentifier = '{}', GamePreviewState = {}",
	              operatingSystem, protocolVersion, clientVersion, clientVersionString, assetHashIdentifier,
	              gamePreviewState);

	// Posicao do bloco RSA - NetworkMessage vai validar o acesso ao buffer
	rsaBlockPositionStart = msg.getBufferPosition();
	const size_t totalExpectedSize = rsaBlockPositionStart + ttrace::utils::constants::RSA_BLOCK_SIZE;

	// Verifica se ha bytes extras ou faltando
	if (payloadBufferWithBlockRsaEncrypted.size() > totalExpectedSize) {
		spdlog::warn("[{}] {} extra bytes after RSA block", __FUNCTION__,
		             payloadBufferWithBlockRsaEncrypted.size() - totalExpectedSize);
	} else if (payloadBufferWithBlockRsaEncrypted.size() < totalExpectedSize) {
		spdlog::warn("[{}] {} bytes missing for complete RSA block", __FUNCTION__,
		             totalExpectedSize - payloadBufferWithBlockRsaEncrypted.size());
		return false;
	}

	spdlog::debug("[{}] Login message complete: rsaBlockPositionStart = {}, RSALength = {}, TotalSize = {} bytes",
	              __FUNCTION__, rsaBlockPositionStart, ttrace::utils::constants::RSA_BLOCK_SIZE, totalExpectedSize);

	return true;
}

std::optional<std::vector<uint8_t>> parseClientFirstMessage(ttrace::protocol::codec::SessionState& session,
                                                            const std::vector<uint8_t>& messageBuffer,
                                                            ttrace::recorder::SessionRecorder* recorder) {
	spdlog::debug("[ClientToServer][FirstMessage] Processing {} bytes.", messageBuffer.size());

	// Incrementa o ID da mensagem para a primeira mensagem
	ttrace::web::nextMessage();

	// Faz uma copia completa da mensagem
	std::vector<uint8_t> modifiedMessageBuffer = messageBuffer;

	// Desembrulha o envelope para obter o payload
	uint8_t opcode = 0;
	std::vector<uint8_t> payloadBufferWithBlockRsaEncrypted;
	if (!extractOpcodeAndPayloadInClientMessage(modifiedMessageBuffer, opcode, payloadBufferWithBlockRsaEncrypted)) {
		spdlog::debug("[{}] Failed to unwrap envelope - waiting for more data.", __FUNCTION__);
		return std::nullopt;
	}

	uint16_t protocolVersion = session.protocolVersion;

	// Analisa o payload e localiza o bloco RSA
	size_t rsaBlockPositionStartInPayload = 0;
	if (!analyzeClientFirstMessage(payloadBufferWithBlockRsaEncrypted, rsaBlockPositionStartInPayload, protocolVersion)) {
		spdlog::error("[{}] Failed to analyze client first message.", __FUNCTION__);
		return std::nullopt;
	}

	session.protocolVersion = protocolVersion;

	std::vector<uint8_t> payloadBufferWithBlockRsa = payloadBufferWithBlockRsaEncrypted;

	// Extrai a chave XTEA e re-criptografa o bloco RSA com a chave publica selecionada
	ttrace::crypto::XteaKey xteaKeys{};
	if (!tryTranslateClientLoginRsa(payloadBufferWithBlockRsaEncrypted, rsaBlockPositionStartInPayload, xteaKeys,
	                                payloadBufferWithBlockRsa, session.rsaKeyType, session.customRsaModulusHex,
	                                session.rsaPrivateKeyPem)) {
		spdlog::error("[{}] Failed to extract XTEA from RSA block", __FUNCTION__);
		return std::nullopt;
	}

	// Grava os dados descriptografados (limpos) da primeira mensagem Cliente->Servidor
	if (recorder) {
		recorder->writeFrame(ttrace::recorder::SessionRecorder::Dir::ClientToServer, payloadBufferWithBlockRsa.data(),
		                     payloadBufferWithBlockRsa.size());
	}

	// Spacer ANTES do log da primeira mensagem
	ttrace::utils::common::spacer();

	// Analisa o pacote e gera um log
	ttrace::protocol::parsers::readClientPacket(
	    session.protocolVersion,
	    std::span<const uint8_t>(payloadBufferWithBlockRsa.data(), payloadBufferWithBlockRsa.size()), 0, {}, &session);

	// Spacer DEPOIS do log da primeira mensagem
	ttrace::utils::common::spacer();

	// Salva a chave XTEA na sessÃƒÆ’Ã‚Â£o
	session.xtea = xteaKeys;

	// Ativa criptografia
	session.encryptionXteaEnabled = true;
	session.firstMessageClientToServer = false;

	// Inicia/Reseta compressão para ambas direções
	session.initCompression();

	// Conexao de jogo nova: as features OTCR (0x43) desta sessao ainda nao chegaram
	ttrace::protocol::OTClientFeatureManager::getInstance().reset();

	spdlog::debug("[{}] Handshake complete -> XTEA set, compression ready.", __FUNCTION__);

	// Agora precisa substituir o bloco RSA no buffer original (modifiedMessageBuffer)
	// O bloco RSA estÃƒÆ’Ã‚Â¡ em payloadBufferEncryptedRsa[rsaBlockPositionStartInPayload .. rsaBlockPositionStartInPayload + RSA_BLOCK_SIZE]
	// Precisa calcular onde isso estÃƒÆ’Ã‚Â¡ no modifiedMessageBuffer (buffer completo com envelope)

	// Calcula o offset do payload no buffer completo
	// Formato: [serverName?\n][u16 blocks][u32 seq+flags][u8 paddingLen][payload...][padding]
	size_t payloadOffsetInPacket = 0;

	// Pula serverName se existir (reutiliza a mesma logica de skipServerNamePrefix)
	size_t position = skipServerNamePrefix(modifiedMessageBuffer);

	// Pula: [u16 blocks][u32 seq+flags][u8 paddingLen]
	// Total: 2 + 4 + 1 = 7 bytes
	payloadOffsetInPacket = position + 2 + 4 + 1;

	// Calcula offset do bloco RSA no buffer completo
	size_t rsaOffsetInPacket = payloadOffsetInPacket + rsaBlockPositionStartInPayload;

	spdlog::debug("[{}] RSA block in packet at offset: {} (payload offset: {}, RSA start position in payload: {})",
	              __FUNCTION__, rsaOffsetInPacket, payloadOffsetInPacket, rsaBlockPositionStartInPayload);

	// Verifica se o offset estÃƒÆ’Ã‚Â¡ vÃƒÆ’Ã‚Â¡lido
	if (rsaOffsetInPacket + ttrace::utils::constants::RSA_BLOCK_SIZE > modifiedMessageBuffer.size()) {
		spdlog::error("[{}] Invalid RSA offset calculation: {} + {} > {}", __FUNCTION__, rsaOffsetInPacket,
		              ttrace::utils::constants::RSA_BLOCK_SIZE, modifiedMessageBuffer.size());
		return std::nullopt;
	}

	// Substitui o bloco RSA no buffer completo
	std::copy(payloadBufferWithBlockRsaEncrypted.begin() + rsaBlockPositionStartInPayload,
	          payloadBufferWithBlockRsaEncrypted.begin() + rsaBlockPositionStartInPayload +
	              ttrace::utils::constants::RSA_BLOCK_SIZE,
	          modifiedMessageBuffer.begin() + rsaOffsetInPacket);

	spdlog::info("RSA block replaced in packet (OpenTibia -> Cipsoft)\n");

	// Se ja encaminhamos bytes parciais ao servidor (ex: server name prefix),
	// remove esses bytes do inicio para nao enviar duplicado
	if (session.clientBytesAlreadyForwarded > 0) {
		if (session.clientBytesAlreadyForwarded <= modifiedMessageBuffer.size()) {
			spdlog::info("[{}] Removing {} already-forwarded bytes from packet start (total packet: {} -> {})", __FUNCTION__,
			             session.clientBytesAlreadyForwarded, modifiedMessageBuffer.size(),
			             modifiedMessageBuffer.size() - session.clientBytesAlreadyForwarded);
			modifiedMessageBuffer.erase(modifiedMessageBuffer.begin(),
			                            modifiedMessageBuffer.begin() + session.clientBytesAlreadyForwarded);
		} else {
			spdlog::error("[{}] clientBytesAlreadyForwarded ({}) > modifiedMessageBuffer.size() ({})", __FUNCTION__,
			              session.clientBytesAlreadyForwarded, modifiedMessageBuffer.size());
		}
		session.clientBytesAlreadyForwarded = 0;
	}

	return modifiedMessageBuffer;
}

bool parseEncryptedXteaClientPacket(const std::vector<uint8_t>& bufferMessage,
                                    ttrace::protocol::codec::SessionState& session, size_t& bytesConsumed,
                                    ttrace::recorder::SessionRecorder* recorder, uint8_t* outOpcode = nullptr) {
	size_t bufferMessageSize = bufferMessage.size();

	// Minimo necessario: 2 (blockSize) + 4 (sequenceNumber/flag) + 8 (pelo menos 1 bloco)
	if (bufferMessageSize < 14) {
		spdlog::error("[{}] Buffer size < 14", __FUNCTION__);
		return false;
	}

	size_t offset = 0;

	// u16: quantidade de blocos de 8 bytes
	uint16_t blockSize = ttrace::utils::common::readU16LittleEndian(&bufferMessage[offset]);
	offset += 2;

	if (blockSize == 0) {
		spdlog::error("[{}] Invalid blockSize: 0", __FUNCTION__);
		return false;
	}

	// Calcula tamanho total do pacote
	size_t encryptedDataSize = blockSize * 8;
	size_t totalPacketSize = 2 + 4 + encryptedDataSize;

	if (bufferMessageSize < totalPacketSize) {
		spdlog::error("[{}] Need {} bytes, have {} bytes", __FUNCTION__, totalPacketSize, bufferMessageSize);
		return false;
	}

	// u32: sequence number + flag de compressao no bit 31
	uint32_t sequenceNumber = ttrace::utils::common::readU32LittleEndian(&bufferMessage[offset]);
	offset += 4;

	// Rastreia o sequence number do cliente para injecao de pacotes
	session.lastClientToServerSequence = sequenceNumber & 0x7FFFFFFFu;

	// Copia dados criptografados para um buffer temporario
	std::vector<uint8_t> encryptedData(encryptedDataSize);
	std::memcpy(encryptedData.data(), &bufferMessage[offset], encryptedDataSize);

	spdlog::debug("[{}] Encrypted data ({} bytes):", __FUNCTION__, encryptedData.size());

	// Descriptografa com XTEA
	ttrace::crypto::xteaDecrypt(encryptedData.data(), encryptedData.size(), session.xtea);

	// Log dos dados apos descriptografia
	spdlog::debug("[{}] Decrypted data ({} bytes):", __FUNCTION__, encryptedData.size());

	// Agora processa os dados descriptografados
	// Estrutura apos descriptografia (formato Tibia 14.05+):
	// - 1 byte: paddingAmount (quantidade de bytes de padding no FINAL)
	// - N bytes: payload (incluindo opcode como primeiro byte)
	// - paddingAmount bytes: padding (descartado)

	if (encryptedData.empty()) {
		spdlog::error("[{}] Decrypted data is empty.", __FUNCTION__);
		return false;
	}

	// Primeiro byte: paddingAmount
	uint8_t paddingAmount = encryptedData[0];
	uint8_t paddingLength = paddingAmount;

	spdlog::debug("[{}] Padding amount: {}", __FUNCTION__, paddingAmount);

	// payload: sem o byte 0 e sem o padding do final
	if (paddingAmount + 1 > encryptedData.size()) {
		spdlog::error("[{}] Invalid padding amount: {} (decrypted size: {})", __FUNCTION__, paddingAmount,
		              encryptedData.size());
		return false;
	}

	// Calcula o tamanho do payload (sem o byte de padding e sem o padding no final)
	// Exemplo: Se encryptedData = 8 bytes, paddingAmount = 4
	//   payloadSize = 8 - 1 (paddingAmount byte) - 4 (padding no final) = 3 bytes
	// Estrutura: [paddingAmount][payload...][padding...]
	size_t payloadSize = encryptedData.size() - 1 - paddingAmount;
	if (payloadSize < 1) {
		spdlog::error("[{}] Payload size too small: {}", __FUNCTION__, payloadSize);
		return false;
	}

	// O primeiro byte do payload E o opcode
	uint8_t opcode = encryptedData[1];
	if (outOpcode) {
		*outOpcode = opcode;
	}

	// Cria um velor com o payload (opcode + corpo do pacote sem o padding no final)
	std::vector<uint8_t> payloadVector(payloadSize);
	std::memcpy(payloadVector.data(), &encryptedData[1], payloadSize);

	bytesConsumed = totalPacketSize;

	// Grava os dados descriptografados (limpos) Cliente->Servidor
	if (recorder) {
		recorder->writeFrame(ttrace::recorder::SessionRecorder::Dir::ClientToServer, payloadVector.data(),
		                     payloadVector.size());
	}

	spdlog::debug("  [ClientPacketParser] Packet processed:");
	spdlog::debug("  Block size: {} (= {} bytes)", blockSize, blockSize * 8);
	spdlog::debug("  SequenceNumber: 0x{:08X}", sequenceNumber);
	spdlog::debug("  Padding length: {}", paddingLength);
	spdlog::debug("  Opcode: 0x{:02X}", opcode);
	spdlog::debug("  Payload size: {} bytes", payloadVector.size());

	uint8_t opcodeClient = payloadVector[0];
	bool shouldAddSpacer = shouldAddClientSpacer(opcodeClient);

	if (shouldAddSpacer) {
		ttrace::utils::common::hexdumpPacketOne(
		    "debug",  // Alterado de "info" para "debug" para corresponder ao nivel do spdlog
		    "[CLIENT][Mensagem Limpa de Entrada do pacote]", payloadVector.data(), payloadVector.size(), true, true);
	}

	// Spacer ANTES do log
	if (shouldAddSpacer) {
		ttrace::utils::common::spacer();
	}

	bool parseSuccess = true;
	try {
		ttrace::protocol::parsers::readClientPacket(session.protocolVersion,
		                                            std::span<const uint8_t>(payloadVector.data(), payloadVector.size()),
		                                            0  // Pacotes do cliente sao processados um por vez
		);
	} catch (...) {
		// Excecao ja foi logada
		// Garante que o espacador DEPOIS ainda execute mesmo com excecao
		parseSuccess = false;
	}

	// Espacador DEPOIS do log (executa mesmo com erro para manter simetria)
	if (shouldAddSpacer) {
		ttrace::utils::common::spacer();
	}

	return parseSuccess;
}

size_t parseClientEncryptionXteaPackets(const std::vector<uint8_t>& bufferMessage,
                                        ttrace::protocol::codec::SessionState& session,
                                        ttrace::recorder::SessionRecorder* recorder) {
	size_t totalOffset = 0;
	size_t packetIndex = 0;

	// Limpa o historico de pacotes parseados desta thread. Sera repopulado
	// pacote-a-pacote abaixo, e e usado pelo logException/analyzePacketBytes
	// para mostrar todos os pacotes lidos com sucesso ate o ponto da falha.
	ttrace::utils::common::resetParsedPackets();

	// Incrementa o ID da mensagem para que todos os pacotes desta mensagem compartilhem o mesmo ID
	ttrace::web::nextMessage();

	spdlog::debug("[{}] Processing message with {} bytes", __FUNCTION__, bufferMessage.size());

	while (totalOffset < bufferMessage.size()) {
		std::vector<uint8_t> remainingBuffer(bufferMessage.begin() + totalOffset, bufferMessage.end());

		size_t bytesConsumed = 0;
		uint8_t opcode = 0;

		spdlog::debug("\n[{}] --- Packet #{} at offset {} ---", __FUNCTION__, packetIndex + 1, totalOffset);

		if (!parseEncryptedXteaClientPacket(remainingBuffer, session, bytesConsumed, recorder, &opcode)) {
			if (remainingBuffer.size() > 0) {
				spdlog::warn("[{}] Falha ao analisar o pacote no byte {}, restando {} bytes sem leitura.", __FUNCTION__,
				             totalOffset, remainingBuffer.size());
			}
			break;
		}

		// Registra este pacote no historico (para diagnostico em caso de falha posterior)
		ttrace::utils::common::recordParsedPacket(
		    {packetIndex + 1, totalOffset, bytesConsumed, opcode,
		     std::string(magic_enum::enum_name(static_cast<ttrace::protocol::enums::ClientOpcode>(opcode)))});

		packetIndex++;
		totalOffset += bytesConsumed;
	}

	spdlog::debug("[Client -> Server] Processed {} packet(s) from message.\n", packetIndex);

	return packetIndex;
}

}  // namespace

namespace ttrace::protocol::parsers {

std::optional<std::vector<uint8_t>>
ClientPacketParser::parseClientMessage(ttrace::protocol::codec::SessionState& session,
                                       std::span<const uint8_t> chunkMessageBuffer,
                                       ttrace::recorder::SessionRecorder* recorder) {
	if (chunkMessageBuffer.empty()) {
		spdlog::warn("[{}] Empty message received.", __FUNCTION__);
		return std::nullopt;
	}

	// Converte o chunk para vector para processamento
	std::vector<uint8_t> messageBuffer(chunkMessageBuffer.begin(), chunkMessageBuffer.end());

	// Primeira mensagem do cliente para o servidor.
	if (session.firstMessageClientToServer) {
		auto modifiedClientFirstMessage = parseClientFirstMessage(session, messageBuffer, recorder);

		if (!modifiedClientFirstMessage.has_value()) {
			spdlog::debug("[{}] Waiting for more data or error occurred", __FUNCTION__);
			return std::nullopt;
		}

		spdlog::debug("[{}] First message processed successfully, returning modified packet ({} bytes)", __FUNCTION__,
		              modifiedClientFirstMessage->size());

		return modifiedClientFirstMessage;
	}

	if (session.encryptionXteaEnabled) {
		// Processa multiplos pacotes da mensagem
		size_t numPacketsInMessage = parseClientEncryptionXteaPackets(messageBuffer, session, recorder);
		if (numPacketsInMessage > 0) {
			spdlog::debug("[{}] Successfully processed {} packet(s)", __FUNCTION__, numPacketsInMessage);
		} else {
			spdlog::warn("[{}] No packets could be parsed from message.", __FUNCTION__);
		}
	}

	return std::nullopt;
}

void ClientPacketParser::parseDecryptedClientPacket(uint16_t protocolVersion, std::span<const uint8_t> packetData) {
	if (packetData.empty())
		return;
	ttrace::web::nextMessage();
	ttrace::protocol::parsers::readClientPacket(protocolVersion, packetData);
}

}  // namespace ttrace::protocol::parsers
