#include "network/proxy/TcpProxy.hpp"

#include <asio/connect.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/post.hpp>
#include <asio/read.hpp>
#include <asio/write.hpp>

#include "crypto/Xtea.hpp"
#include "network/store/GameEndpointStore.hpp"
#include "protocol/TrafficStats.hpp"
#include "protocol/codec/SessionState.hpp"
#include "protocol/parsers/ClientPacketParser.hpp"
#include "protocol/parsers/ServerPacketParser.hpp"
#include "recorder/Recorder.hpp"
#include "utils/Common.hpp"
#include "utils/PacketFraming.hpp"
#include "web/PacketNotifier.hpp"

using tcp = asio::ip::tcp;

// ============================================================================
// AJUSTE DE SEQUENCE NUMBER
// ============================================================================

/// Aplica um offset ao sequence number de todos os pacotes no buffer raw TCP.
/// Formato do stream: [u16 blockCount][u32 seqAndFlags][blockCount*8 bytes]...
/// O sequence number esta nos bytes 2-5 de cada pacote (little-endian).
/// O bit 31 e a flag de compressao e deve ser preservado.
static void applySequenceOffset(std::vector<uint8_t>& buffer, uint32_t offset) {
	size_t pos = 0;
	while (pos + 6 <= buffer.size()) {
		uint16_t blockCount = static_cast<uint16_t>(buffer[pos]) | (static_cast<uint16_t>(buffer[pos + 1]) << 8);

		if (blockCount == 0)
			break;

		size_t packetSize = 2 + 4 + static_cast<size_t>(blockCount) * 8;
		if (pos + packetSize > buffer.size())
			break;

		// Le seqAndFlags (bytes 2-5 relativo ao inicio do pacote)
		uint32_t seqAndFlags = static_cast<uint32_t>(buffer[pos + 2]) | (static_cast<uint32_t>(buffer[pos + 3]) << 8) |
		                       (static_cast<uint32_t>(buffer[pos + 4]) << 16) |
		                       (static_cast<uint32_t>(buffer[pos + 5]) << 24);

		// Sequence 0 = connection ping (opcode 0x1C). O servidor OTServ
		// pula esses pacotes SEM incrementar clientSequenceNumber.
		// Se adicionarmos offset, o seq deixa de ser 0 e o servidor
		// tenta validar como pacote normal, incrementando o contador
		// erroneamente e dessincronizando todos os pacotes seguintes.
		if (seqAndFlags == 0) {
			pos += packetSize;
			continue;
		}

		// Preserva bit 31 (compression flag), soma offset ao sequence
		uint32_t flags = seqAndFlags & 0x80000000u;
		uint32_t seq = seqAndFlags & 0x7FFFFFFFu;
		seq += offset;
		uint32_t newSeqAndFlags = flags | (seq & 0x7FFFFFFFu);

		// Escreve de volta
		buffer[pos + 2] = static_cast<uint8_t>(newSeqAndFlags & 0xFF);
		buffer[pos + 3] = static_cast<uint8_t>((newSeqAndFlags >> 8) & 0xFF);
		buffer[pos + 4] = static_cast<uint8_t>((newSeqAndFlags >> 16) & 0xFF);
		buffer[pos + 5] = static_cast<uint8_t>((newSeqAndFlags >> 24) & 0xFF);

		pos += packetSize;
	}
}

// ============================================================================
// TcpProxy - Implementacao
// ============================================================================

TcpProxy::TcpProxy(asio::io_context& ioContext, const std::string& listenAddress, int listenPort,
                   GameEndpointStore& endpointStore, ttrace::recorder::SessionRecorder* recorder)
    : m_io(ioContext), m_acceptor(ioContext), m_endpointStore(endpointStore), m_recorder(recorder) {
	tcp::endpoint endpoint(asio::ip::make_address(listenAddress), static_cast<unsigned short>(listenPort));

	m_acceptor.open(endpoint.protocol());
	m_acceptor.set_option(tcp::acceptor::reuse_address(true));
	m_acceptor.bind(endpoint);
	m_acceptor.listen();

	m_listenPort = m_acceptor.local_endpoint().port();
}

void TcpProxy::closeSession(const std::shared_ptr<tcp::socket>& clientSocket,
                            const std::shared_ptr<tcp::socket>& serverSocket,
                            const std::shared_ptr<ttrace::protocol::codec::SessionState>& session) {
	// Limpa a sessao ativa e filas pendentes se for a mesma sessao
	{
		std::lock_guard<std::mutex> lock(m_activeSessionMutex);
		if (m_activeSession == session) {
			m_activeClientSocket.reset();
			m_activeServerSocket.reset();
			m_activeSession.reset();
			m_pendingInjectionsToServer.clear();
			m_pendingInjectionsToClient.clear();
		}
	}
	std::error_code closeError;
	clientSocket->shutdown(tcp::socket::shutdown_both, closeError);
	clientSocket->close(closeError);
	serverSocket->shutdown(tcp::socket::shutdown_both, closeError);
	serverSocket->close(closeError);
	session->clientAccumulationBuffer.clear();
	session->clientAccumulationBuffer.shrink_to_fit();
	session->serverAccumulationBuffer.clear();
	session->serverAccumulationBuffer.shrink_to_fit();
	session->endCompression();
}

void TcpProxy::start() {
	spdlog::info("Proxy TCP iniciado com conexao camuflada em {}:{}.", m_acceptor.local_endpoint().address().to_string(),
	             m_listenPort);
	scheduleNextAccept();
}

void TcpProxy::scheduleNextAccept() {
	auto clientSocket = std::make_shared<tcp::socket>(m_io);

	m_acceptor.async_accept(*clientSocket, [this, clientSocket](const std::error_code& error) {
		if (error) {
			spdlog::error("[TcpProxy::scheduleNextAccept] Accept error: {}", error.message());
			scheduleNextAccept();
			return;
		}

		spdlog::info("[TcpProxy::scheduleNextAccept] Client connected from {}",
		             clientSocket->remote_endpoint().address().to_string());

		connectClientToGameServer(clientSocket);
		scheduleNextAccept();
	});
}

void TcpProxy::connectClientToGameServer(std::shared_ptr<tcp::socket> clientSocket) {
	// Seleciona um endpoint de servidor de jogo
	auto endpointOptional = m_endpointStore.selectPrimaryEndpoint();
	if (!endpointOptional) {
		spdlog::warn("[TcpProxy::connectClientToGameServer] No game server endpoint available, closing client connection");
		std::error_code error;
		clientSocket->shutdown(tcp::socket::shutdown_both, error);
		clientSocket->close(error);
		return;
	}

	const std::string serverHost = endpointOptional->host;
	const int serverPort = endpointOptional->port;

	spdlog::info("Conectando ao servidor em {}:{}.", serverHost, serverPort);
	auto serverSocket = std::make_shared<tcp::socket>(m_io);

	// Buffers de leitura reutilizaveis
	auto clientReadBuffer = std::make_shared<std::vector<uint8_t>>(8192);
	auto serverReadBuffer = std::make_shared<std::vector<uint8_t>>(8192);

	// Estado da sessao (XTEA, assembly buffers, etc)
	auto session = std::make_shared<ttrace::protocol::codec::SessionState>();
	session->rsaKeyType = m_rsaKeyType;
	session->customRsaModulusHex = m_customRsaModulusHex;
	session->rsaPrivateKeyPem = m_rsaPrivateKeyPem;

	// Resolve o hostname do servidor
	auto resolver = std::make_shared<tcp::resolver>(m_io);
	resolver->async_resolve(
	    serverHost, std::to_string(serverPort),
	    [this, clientSocket, serverSocket, resolver, clientReadBuffer, serverReadBuffer, session, serverHost,
	     serverPort](const std::error_code& resolveError, tcp::resolver::results_type results) {
		    if (resolveError) {
			    spdlog::warn("[TcpProxy::connectClientToGameServer] Failed to resolve {}:{}: {}", serverHost, serverPort,
			                 resolveError.message());
			    std::error_code error;
			    clientSocket->shutdown(tcp::socket::shutdown_both, error);
			    clientSocket->close(error);
			    return;
		    }

		    // Conecta ao servidor de jogo
		    asio::async_connect(*serverSocket, results,
		                        [this, clientSocket, serverSocket, clientReadBuffer, serverReadBuffer,
		                         session](const std::error_code& connectError, const tcp::endpoint&) {
			                        if (connectError) {
				                        spdlog::warn("[TcpProxy::connectClientToGameServer] Failed to connect to server: {}",
				                                     connectError.message());
				                        std::error_code error;
				                        clientSocket->shutdown(tcp::socket::shutdown_both, error);
				                        clientSocket->close(error);
				                        return;
			                        }

			                        spdlog::info("Conexao ao servidor foi um sucesso.\n\n");

			                        // Armazena referencia da sessao ativa para injecao de pacotes
			                        {
				                        std::lock_guard<std::mutex> lock(m_activeSessionMutex);
				                        m_activeClientSocket = clientSocket;
				                        m_activeServerSocket = serverSocket;
				                        m_activeSession = session;
			                        }

			                        // Inicia as leituras bidirecionais
			                        onClientRead(clientSocket, serverSocket, session, clientReadBuffer);
			                        onServerRead(clientSocket, serverSocket, session, serverReadBuffer);
		                        });
	    });
}

// ============================================================================
// CLIENTE -> SERVIDOR
// ============================================================================
void TcpProxy::onClientRead(std::shared_ptr<tcp::socket> clientSocket, std::shared_ptr<tcp::socket> serverSocket,
                            std::shared_ptr<ttrace::protocol::codec::SessionState> session,
                            std::shared_ptr<std::vector<uint8_t>> clientReadBuffer) {
	clientSocket->async_read_some(asio::buffer(*clientReadBuffer), [this, clientSocket, serverSocket, session,
	                                                                clientReadBuffer](const std::error_code& error,
	                                                                                  size_t bytesRead) {
		if (error) {
			if (error != asio::error::eof) {
				spdlog::warn("[{}] Client read error: {}", __FUNCTION__, error.message());
			}
			closeSession(clientSocket, serverSocket, session);
			return;
		}

		if (bytesRead == 0) {
			onClientRead(clientSocket, serverSocket, session, clientReadBuffer);
			return;
		}

		ttrace::protocol::TrafficStats::instance().recordBytes(ttrace::protocol::PacketDirection::Client, bytesRead);

		// Adiciona os novos dados ao buffer de acumulacao
		session->clientAccumulationBuffer.insert(session->clientAccumulationBuffer.end(), clientReadBuffer->begin(),
		                                         clientReadBuffer->begin() + bytesRead);

		spdlog::debug("[{}] Received {} bytes, accumulation buffer now has {} bytes", __FUNCTION__, bytesRead,
		              session->clientAccumulationBuffer.size());

		if (session->clientAccumulationBuffer.size() > ttrace::utils::constants::MAX_ACCUMULATION_BUFFER_SIZE) {
			spdlog::error("[{}] Buffer do cliente passou de {} bytes sem formar um pacote; encerrando a sessao.",
			              __FUNCTION__, ttrace::utils::constants::MAX_ACCUMULATION_BUFFER_SIZE);
			closeSession(clientSocket, serverSocket, session);
			return;
		}

		// Tenta processar o pacote a partir do buffer acumulado
		std::optional<std::vector<uint8_t>> modifiedClientFirstMessage;
		try {
			modifiedClientFirstMessage = ttrace::protocol::parsers::ClientPacketParser::parseClientMessage(
			    *session,
			    std::span<const uint8_t>(session->clientAccumulationBuffer.data(), session->clientAccumulationBuffer.size()),
			    m_recorder);
		} catch (const std::exception& e) {
			spdlog::error("[{}] Exception parsing client message: {}", __FUNCTION__, e.what());
			closeSession(clientSocket, serverSocket, session);
			return;
		}

		if (modifiedClientFirstMessage.has_value()) {
			// Renomeia o arquivo .oxr com o nome do personagem e o nome do mundo
			if (m_recorder && !session->characterName.empty()) {
				auto ep = m_endpointStore.selectPrimaryEndpoint();
				const std::string worldName = ep ? ep->worldName : "";
				m_recorder->renameFile(session->characterName, worldName);
			}

			// Pacote processado com sucesso, envia ao servidor
			auto packetToSend = std::make_shared<std::vector<uint8_t>>(std::move(modifiedClientFirstMessage.value()));

			// Limpa o buffer de acumulacao (ja processamos tudo)
			session->clientAccumulationBuffer.clear();

			asio::async_write(*serverSocket, asio::buffer(*packetToSend),
			                  [packetToSend](const std::error_code& writeError, size_t bytesWritten) {
				                  if (writeError) {
					                  spdlog::warn("[{}] Failed to forward ClientToServer packet: {}", __FUNCTION__,
					                               writeError.message());
				                  } else {
					                  spdlog::debug("[{}] ClientToServer {} bytes forwarded (MODIFIED - RSA re-encrypted)\n",
					                                __FUNCTION__, bytesWritten);
				                  }
			                  });
		} else if (!session->firstMessageClientToServer) {
			// Nao e a primeira mensagem, entao usa o pacote original
			// Para mensagens subsequentes, precisamos enviar o que temos no buffer
			auto packetToSend = std::make_shared<std::vector<uint8_t>>(session->clientAccumulationBuffer);

			// Limpa o buffer de acumulacao
			session->clientAccumulationBuffer.clear();

			// Drena injecoes pendentes e le o offset sob o mutex para evitar race condition
			// com sendRawPacket (que roda na thread do web server)
			std::vector<std::shared_ptr<std::vector<uint8_t>>> pendingInjections;
			uint32_t seqOffset = 0;
			{
				std::lock_guard<std::mutex> lock(m_activeSessionMutex);
				pendingInjections = std::move(m_pendingInjectionsToServer);
				m_pendingInjectionsToServer.clear();
				seqOffset = session->clientToServerSeqOffset;
			}

			// Aplica offset de sequence number se houve injecao de pacotes
			if (seqOffset > 0 && session->encryptionXteaEnabled) {
				applySequenceOffset(*packetToSend, seqOffset);
			}

			// Se ha injecoes pendentes, prepende-as ao pacote real.
			// Isso garante que o servidor receba os pacotes injetados ANTES
			// do pacote real ajustado, mantendo a sequencia correta.
			if (!pendingInjections.empty()) {
				size_t totalSize = packetToSend->size();
				for (const auto& inj : pendingInjections) {
					totalSize += inj->size();
				}

				auto combined = std::make_shared<std::vector<uint8_t>>();
				combined->reserve(totalSize);

				// Primeiro: todos os pacotes injetados (ja com sequence correto)
				for (const auto& inj : pendingInjections) {
					combined->insert(combined->end(), inj->begin(), inj->end());
				}

				// Depois: o pacote real com sequence ajustado
				combined->insert(combined->end(), packetToSend->begin(), packetToSend->end());

				packetToSend = combined;

				spdlog::info("[onClientRead] Prepended {} pending injection(s) before real packet ({} total bytes)",
				             pendingInjections.size(), packetToSend->size());
			}

			asio::async_write(*serverSocket, asio::buffer(*packetToSend),
			                  [packetToSend](const std::error_code& writeError, size_t bytesWritten) {
				                  if (writeError) {
					                  spdlog::warn("[{}] Failed to forward ClientToServer packet: {}", __FUNCTION__,
					                               writeError.message());
				                  } else {
					                  spdlog::debug("[{}] ClientToServer {} bytes forwarded (raw)\n", __FUNCTION__, bytesWritten);
				                  }
			                  });
		} else {
			// E a primeira mensagem mas ainda nao temos dados suficientes
			spdlog::debug("[{}] Waiting for more data (buffer has {} bytes)", __FUNCTION__,
			              session->clientAccumulationBuffer.size());

			// Encaminha os dados brutos ao servidor imediatamente
			// O servidor precisa receber o prefixo do nome do servidor (ex: "Ombra\n")
			// para rotear a conexao ao mundo de jogo correto, senao da timeout
			auto rawForward = std::make_shared<std::vector<uint8_t>>(clientReadBuffer->begin(),
			                                                         clientReadBuffer->begin() + bytesRead);

			// Rastreia quantos bytes ja foram encaminhados ao servidor
			session->clientBytesAlreadyForwarded += bytesRead;

			spdlog::info("[{}] Forwarding {} raw bytes to server while accumulating first message (total forwarded: {})",
			             __FUNCTION__, bytesRead, session->clientBytesAlreadyForwarded);

			asio::async_write(
			    *serverSocket, asio::buffer(*rawForward),
			    [rawForward](const std::error_code& writeError, size_t bytesWritten) {
				    if (writeError) {
					    spdlog::warn("[{}] Failed to forward raw data while waiting: {}", __FUNCTION__, writeError.message());
				    } else {
					    spdlog::debug("[{}] Forwarded {} raw bytes to server while accumulating", __FUNCTION__, bytesWritten);
				    }
			    });
		}

		onClientRead(clientSocket, serverSocket, session, clientReadBuffer);
	});
}

// ============================================================================
// SERVIDOR -> CLIENTE
// ============================================================================

bool TcpProxy::processServerAccumulationBuffer(ttrace::protocol::codec::SessionState& session) {
	using ttrace::utils::framing::FrameStatus;

	// Processa pacotes do buffer de acumulacao
	// Continua processando enquanto houver pacotes completos no buffer
	while (!session.serverAccumulationBuffer.empty()) {
		const size_t bufferSize = session.serverAccumulationBuffer.size();
		const std::span<const uint8_t> pending(session.serverAccumulationBuffer.data(), bufferSize);

		// Valida o tamanho declarado antes de esperar mais bytes
		const auto frame = ttrace::utils::framing::inspectFrame(pending);
		if (frame.status == FrameStatus::Invalid) {
			spdlog::error("[{}] Tamanho de pacote declarado invalido ({} bytes, limite {}); stream dessincronizado.",
			              __FUNCTION__, frame.totalSize, ttrace::utils::constants::MAX_DECLARED_PACKET_SIZE);
			return false;
		}
		if (frame.status == FrameStatus::NeedMoreData) {
			spdlog::debug("[{}] Waiting for more data (buffer has {} bytes, need {})", __FUNCTION__, bufferSize,
			              frame.totalSize);
			break;
		}

		size_t bytesConsumed = ttrace::protocol::parsers::ServerPacketParser::parseServerMessage(session, pending,
		                                                                                         m_recorder);

		if (bytesConsumed == 0 || bytesConsumed > bufferSize) {
			// O pacote esta inteiro no buffer mas o parser nao conseguiu usa-lo. Descarta so
			// esse pacote para nao travar o buffer esperando dados que nunca vao resolver.
			spdlog::warn("[{}] Parser nao consumiu um pacote completo de {} bytes; descartando.", __FUNCTION__,
			             frame.totalSize);
			bytesConsumed = frame.totalSize;
		}

		// Remove os bytes ja consumidos do buffer
		spdlog::debug("[{}] Consumed {} bytes, removing from buffer", __FUNCTION__, bytesConsumed);

		session.serverAccumulationBuffer.erase(session.serverAccumulationBuffer.begin(),
		                                       session.serverAccumulationBuffer.begin() + bytesConsumed);
	}
	return true;
}

void TcpProxy::onServerRead(std::shared_ptr<tcp::socket> clientSocket, std::shared_ptr<tcp::socket> serverSocket,
                            std::shared_ptr<ttrace::protocol::codec::SessionState> session,
                            std::shared_ptr<std::vector<uint8_t>> serverReadBuffer) {
	serverSocket->async_read_some(asio::buffer(*serverReadBuffer), [this, clientSocket, serverSocket, session,
	                                                                serverReadBuffer](const std::error_code& error,
	                                                                                  size_t bytesRead) {
		if (error) {
			if (error != asio::error::eof) {
				spdlog::warn("[TcpProxy::onServerRead] Server read error: {}", error.message());
			}
			closeSession(clientSocket, serverSocket, session);
			return;
		}

		if (bytesRead == 0) {
			onServerRead(clientSocket, serverSocket, session, serverReadBuffer);
			return;
		}

		ttrace::protocol::TrafficStats::instance().recordBytes(ttrace::protocol::PacketDirection::Server, bytesRead);

		// Adiciona os novos dados ao buffer de acumulacao
		session->serverAccumulationBuffer.insert(session->serverAccumulationBuffer.end(), serverReadBuffer->begin(),
		                                         serverReadBuffer->begin() + bytesRead);

		spdlog::debug("[onServerRead] Received {} bytes, accumulation buffer now has {} bytes", bytesRead,
		              session->serverAccumulationBuffer.size());

		if (session->serverAccumulationBuffer.size() > ttrace::utils::constants::MAX_ACCUMULATION_BUFFER_SIZE) {
			spdlog::error("[TcpProxy::onServerRead] Buffer do servidor passou de {} bytes sem formar um pacote; "
			              "encerrando a sessao.",
			              ttrace::utils::constants::MAX_ACCUMULATION_BUFFER_SIZE);
			closeSession(clientSocket, serverSocket, session);
			return;
		}

		// Processa pacotes do buffer de acumulacao
		bool streamOk = true;
		try {
			streamOk = processServerAccumulationBuffer(*session);
		} catch (const std::exception& e) {
			spdlog::error("[TcpProxy::onServerRead] Exception in processServerAccumulationBuffer: {}", e.what());
			session->serverAccumulationBuffer.clear();
		} catch (...) {
			spdlog::error("[TcpProxy::onServerRead] Unknown exception in processServerAccumulationBuffer");
			session->serverAccumulationBuffer.clear();
		}

		if (!streamOk) {
			closeSession(clientSocket, serverSocket, session);
			return;
		}

		// Cria um pacote para encaminhar os dados brutos ao cliente
		auto rawPacket = std::make_shared<std::vector<uint8_t>>(serverReadBuffer->begin(),
		                                                        serverReadBuffer->begin() + bytesRead);

		// Drena injecoes pendentes server->client e le o offset sob o mutex
		std::vector<std::shared_ptr<std::vector<uint8_t>>> pendingInjections;
		uint32_t seqOffset = 0;
		{
			std::lock_guard<std::mutex> lock(m_activeSessionMutex);
			pendingInjections = std::move(m_pendingInjectionsToClient);
			m_pendingInjectionsToClient.clear();
			seqOffset = session->serverToClientSeqOffset;
		}

		// Aplica offset de sequence number se houve injecao de pacotes server->client
		if (seqOffset > 0 && session->encryptionXteaEnabled && !session->firstMessageServerToClient) {
			applySequenceOffset(*rawPacket, seqOffset);
		}

		// Se ha injecoes pendentes server->client, prepende-as ao pacote real
		if (!pendingInjections.empty() && !session->firstMessageServerToClient) {
			size_t totalSize = rawPacket->size();
			for (const auto& inj : pendingInjections) {
				totalSize += inj->size();
			}

			auto combined = std::make_shared<std::vector<uint8_t>>();
			combined->reserve(totalSize);

			for (const auto& inj : pendingInjections) {
				combined->insert(combined->end(), inj->begin(), inj->end());
			}
			combined->insert(combined->end(), rawPacket->begin(), rawPacket->end());

			rawPacket = combined;

			spdlog::info("[onServerRead] Prepended {} pending injection(s) before real packet ({} total bytes)",
			             pendingInjections.size(), rawPacket->size());
		}

		// Encaminha os dados brutos para o cliente
		asio::async_write(
		    *clientSocket, asio::buffer(*rawPacket), [rawPacket](const std::error_code& writeError, size_t bytesWritten) {
			    if (writeError) {
				    spdlog::warn("[TcpProxy::onServerRead] Failed to forward ServerToClient packet: {}", writeError.message());
			    } else {
				    spdlog::debug("[TcpProxy::onServerRead] ServerToClient {} bytes forwarded (raw)\n", bytesWritten);
			    }
		    });

		onServerRead(clientSocket, serverSocket, session, serverReadBuffer);
	});
}

// ============================================================================
// INJECAO DE PACOTES
// ============================================================================

bool TcpProxy::sendRawPacket(const std::string& direction, const std::vector<uint8_t>& rawPayload) {
	if (rawPayload.empty()) {
		spdlog::warn("[TcpProxy::sendRawPacket] Empty payload");
		return false;
	}

	// Copia os shared_ptr sob o mutex e libera antes do async_write
	std::shared_ptr<asio::ip::tcp::socket> targetSocket;
	ttrace::crypto::XteaKey xteaKey{};
	bool xteaEnabled = false;
	uint32_t nextSequence = 0;

	{
		std::lock_guard<std::mutex> lock(m_activeSessionMutex);

		if (!m_activeSession || !m_activeClientSocket || !m_activeServerSocket) {
			spdlog::warn("[TcpProxy::sendRawPacket] No active session to inject packet");
			return false;
		}

		if (!m_activeClientSocket->is_open() || !m_activeServerSocket->is_open()) {
			spdlog::warn("[TcpProxy::sendRawPacket] Active session sockets are closed");
			return false;
		}

		targetSocket = (direction == "server") ? m_activeServerSocket : m_activeClientSocket;
		xteaEnabled = m_activeSession->encryptionXteaEnabled;
		if (xteaEnabled) {
			xteaKey = m_activeSession->xtea;
		}

		// Calcula o sequence number para o pacote injetado:
		// Usa o ultimo sequence visto + offset atual + 1
		// Depois incrementa o offset para que pacotes reais subsequentes sejam ajustados
		if (direction == "server") {
			m_activeSession->clientToServerSeqOffset++;
			nextSequence = m_activeSession->lastClientToServerSequence + m_activeSession->clientToServerSeqOffset;
		} else {
			m_activeSession->serverToClientSeqOffset++;
			nextSequence = m_activeSession->lastServerToClientSequence + m_activeSession->serverToClientSeqOffset;
		}
	}
	// mutex liberado aqui

	if (xteaEnabled) {
		// Empacota o payload no formato Tibia 14.05+ com XTEA
		// Formato: [u16 blockCount][u32 sequenceNumber][u8 paddingSize][payload][padding]
		// Cada bloco tem 8 bytes, o total dos blocos deve ser multiplo de 8

		// payload: [paddingLen (1 byte)] + [rawPayload] + [paddingBytes]
		size_t innerLen = 1 + rawPayload.size();  // paddingLen byte + payload
		size_t paddingNeeded = (8 - (innerLen % 8)) % 8;
		size_t encryptedDataSize = innerLen + paddingNeeded;
		uint16_t blockCount = static_cast<uint16_t>(encryptedDataSize / 8);

		std::vector<uint8_t> encryptedData(encryptedDataSize, 0);
		encryptedData[0] = static_cast<uint8_t>(paddingNeeded);  // padding amount
		std::copy(rawPayload.begin(), rawPayload.end(), encryptedData.begin() + 1);
		// Padding bytes ficam como zeros

		// Encripta com XTEA
		ttrace::crypto::xteaEncrypt(encryptedData.data(), encryptedData.size(), xteaKey);

		// Monta o pacote completo: [u16 blockCount][u32 seqNumber][encryptedData]
		std::vector<uint8_t> packet(2 + 4 + encryptedDataSize);
		packet[0] = static_cast<uint8_t>(blockCount & 0xFF);
		packet[1] = static_cast<uint8_t>((blockCount >> 8) & 0xFF);
		// Sequence number rastreado da sessao
		packet[2] = static_cast<uint8_t>(nextSequence & 0xFF);
		packet[3] = static_cast<uint8_t>((nextSequence >> 8) & 0xFF);
		packet[4] = static_cast<uint8_t>((nextSequence >> 16) & 0xFF);
		packet[5] = static_cast<uint8_t>((nextSequence >> 24) & 0xFF);
		std::copy(encryptedData.begin(), encryptedData.end(), packet.begin() + 6);

		auto packetBuf = std::make_shared<std::vector<uint8_t>>(std::move(packet));
		spdlog::info("[TcpProxy::sendRawPacket] Queuing encrypted packet ({} bytes, {} blocks, seq={}) to {}",
		             packetBuf->size(), blockCount, nextSequence, direction);

		// Notifica o sniffer sobre o pacote injetado
		if (ttrace::web::g_packetNotifier) {
			uint8_t opcode = rawPayload[0];
			// Pacote "enviado ao server" foi originado "do client"
			std::string dirLabel = (direction == "server") ? "client" : "server";
			ttrace::web::nextMessage();
			ttrace::web::g_packetNotifier(dirLabel, opcode, "INJECTED", rawPayload.size(), rawPayload.data(),
			                              rawPayload.size(), "[Injected packet]");
		}

		// Armazena o pacote como pendente ao inves de enviar diretamente.
		// O pacote sera enviado sincronizado com o fluxo real de pacotes
		// em onClientRead/onServerRead, garantindo a ordem correta de sequence numbers.
		{
			std::lock_guard<std::mutex> lock(m_activeSessionMutex);
			if (direction == "server") {
				m_pendingInjectionsToServer.push_back(packetBuf);
			} else {
				m_pendingInjectionsToClient.push_back(packetBuf);
			}
		}
	} else {
		// Sem encriptacao - envia raw diretamente via post (sem sequence numbers)
		auto packetBuf = std::make_shared<std::vector<uint8_t>>(rawPayload);
		spdlog::info("[TcpProxy::sendRawPacket] Sending raw packet ({} bytes) to {}", packetBuf->size(), direction);

		asio::post(m_io, [targetSocket, packetBuf, direction]() {
			asio::async_write(*targetSocket, asio::buffer(*packetBuf),
			                  [packetBuf, direction](const std::error_code& ec, size_t bytesWritten) {
				                  if (ec) {
					                  spdlog::warn("[TcpProxy::sendRawPacket] Failed to send to {}: {}", direction, ec.message());
				                  } else {
					                  spdlog::info("[TcpProxy::sendRawPacket] Successfully sent {} bytes to {}", bytesWritten,
					                               direction);
				                  }
			                  });
		});
	}

	return true;
}
