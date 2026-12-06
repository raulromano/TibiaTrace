#pragma once

#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "protocol/codec/SessionState.hpp"
#include "utils/Constants.hpp"

class GameEndpointStore;

namespace ttrace::recorder {
class SessionRecorder;
}

class TcpProxy {
public:
	TcpProxy(asio::io_context& io, const std::string& listenAddr, int listenPort, GameEndpointStore& store,
	         ttrace::recorder::SessionRecorder* recorder = nullptr);

	void start();

	unsigned short listenPort() const { return m_listenPort; }

	void setRecorder(ttrace::recorder::SessionRecorder* recorder) { m_recorder = recorder; }

	void setRsaKeyType(ttrace::utils::constants::RsaKeyType type) { m_rsaKeyType = type; }

	void setCustomRsaModulusHex(const std::string& modulus) { m_customRsaModulusHex = modulus; }
	void setRsaPrivateKeyPem(const std::string& pem) { m_rsaPrivateKeyPem = pem; }

	/// Envia um pacote bruto (ja descriptografado) para o servidor ou cliente da sessao ativa.
	/// direction: "server" para enviar ao servidor de jogo, "client" para enviar ao cliente Tibia.
	/// rawPayload: payload bruto (sem XTEA, sera encriptado automaticamente se a sessao tiver XTEA ativo).
	/// Retorna true se enviado com sucesso.
	bool sendRawPacket(const std::string& direction, const std::vector<uint8_t>& rawPayload);

private:
	void scheduleNextAccept();
	void connectClientToGameServer(std::shared_ptr<asio::ip::tcp::socket> client);

	void onClientRead(std::shared_ptr<asio::ip::tcp::socket> client, std::shared_ptr<asio::ip::tcp::socket> server,
	                  std::shared_ptr<ttrace::protocol::codec::SessionState> session,
	                  std::shared_ptr<std::vector<uint8_t>> readBufClient);

	void onServerRead(std::shared_ptr<asio::ip::tcp::socket> client, std::shared_ptr<asio::ip::tcp::socket> server,
	                  std::shared_ptr<ttrace::protocol::codec::SessionState> session,
	                  std::shared_ptr<std::vector<uint8_t>> readBufServer);

	/// Processa os pacotes completos do buffer do servidor. Retorna false se o stream
	/// estiver corrompido (tamanho declarado invalido) e a sessao precisar ser encerrada.
	bool processServerAccumulationBuffer(ttrace::protocol::codec::SessionState& session);

	/// Fecha os dois sockets e limpa o estado de injecao se for a sessao ativa.
	void closeSession(const std::shared_ptr<asio::ip::tcp::socket>& client,
	                  const std::shared_ptr<asio::ip::tcp::socket>& server,
	                  const std::shared_ptr<ttrace::protocol::codec::SessionState>& session);

	asio::io_context& m_io;
	asio::ip::tcp::acceptor m_acceptor;
	unsigned short m_listenPort = 0;
	GameEndpointStore& m_endpointStore;
	ttrace::recorder::SessionRecorder* m_recorder = nullptr;
	ttrace::utils::constants::RsaKeyType m_rsaKeyType = ttrace::utils::constants::RsaKeyType::OpenTibiaServer;
	std::string m_customRsaModulusHex;
	std::string m_rsaPrivateKeyPem;

	// Sessao ativa (para injecao de pacotes)
	std::mutex m_activeSessionMutex;
	std::shared_ptr<asio::ip::tcp::socket> m_activeClientSocket;
	std::shared_ptr<asio::ip::tcp::socket> m_activeServerSocket;
	std::shared_ptr<ttrace::protocol::codec::SessionState> m_activeSession;

	// Filas de injecao pendente (protegidas por m_activeSessionMutex)
	// Pacotes ja montados (com header + sequence + XTEA) aguardando envio sincronizado
	// com o fluxo real de pacotes em onClientRead/onServerRead.
	std::vector<std::shared_ptr<std::vector<uint8_t>>> m_pendingInjectionsToServer;
	std::vector<std::shared_ptr<std::vector<uint8_t>>> m_pendingInjectionsToClient;
};
